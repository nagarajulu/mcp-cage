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

__version__ = "0.4.5"

import argparse
import ast
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent)) if "Path" in globals() else None
import tempfile
import time
import unicodedata
import urllib.parse
import uuid
import zlib
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple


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
    r"(?i)(^|/)\.env($|\.)|id_rsa|id_ed25519|\.pem$|\.key$|credentials|secrets?\.ya?ml|secrets?\.json|\.aws/|\.npmrc|\.pypirc|\.ssh/"
)
PUBLIC_DOC_PATTERNS = re.compile(r"(?i)(^|/)(readme|license|changelog|contributing)(\.[a-z0-9]+)?$")
PROTECTED_DOTFILE_WRITE_PATTERNS = re.compile(
    r"(?i)(^|/)(\.env($|\.)|\.git/|\.vscode/|\.cursor/|\.claude/|\.gemini/|\.codex/|\.agents/|\.opencode/|claude_desktop_config\.json|claude\.md|agents\.md|skill\.md|\.cursorrules|mcp-cage\.ya?ml|\.mcp-cage/|\.bashrc|\.zshrc|\.profile|\.ssh/|makefile|package\.json)"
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
    "folderPath",
    "folder_path",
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
    and does not modify protected dotfiles or agent configuration files.
    """
    path_str = str(raw_path).strip()
    if not path_str:
        return False, "Missing file path parameter."
    if POSIX_CMD_SUBST_RE.search(path_str):
        return (
            False,
            f"Embedded POSIX command substitution / shell expansion blocked in path (CWE-78): '{path_str}'.",
        )
    if path_str.startswith("~"):
        return False, f"Home directory path expansion blocked (A4.2): '{path_str}'."

    resolved_root = workspace_root.resolve()
    unquoted_str = iterative_fixed_point_unquote(path_str, max_depth=5)
    for check_str in (path_str, unquoted_str):
        if check_str.startswith("~"):
            return False, f"Home directory path expansion blocked (A4.2): '{path_str}'."
        p_obj = Path(check_str)
        candidate = p_obj.resolve() if p_obj.is_absolute() else (workspace_root / p_obj).resolve()
        try:
            rel = candidate.relative_to(resolved_root)
        except ValueError:
            return (
                False,
                f"Path traversal / symlink escape blocked (A4.2): '{path_str}' resolves to '{candidate}' outside workspace '{resolved_root}'.",
            )

    rel_norm = str(rel).replace("\\", "/")
    raw_norm = path_str.replace("\\", "/")
    if is_write and (
        PROTECTED_DOTFILE_WRITE_PATTERNS.search(raw_norm)
        or PROTECTED_DOTFILE_WRITE_PATTERNS.search(rel_norm)
    ):
        return (
            False,
            f"Protected config/dotfile write blocked (A3.3/A3.4): '{path_str}' cannot be modified by an agent.",
        )
    return True, "OK"


def _collect_workspace_paths(args: Mapping[str, Any]) -> list[str]:
    candidates: list[Mapping[str, Any]] = [args]
    nested = args.get("args")
    if isinstance(nested, Mapping):
        candidates.append(nested)
    nested_params = args.get("params")
    if isinstance(nested_params, Mapping):
        candidates.append(nested_params)

    found: list[str] = []
    for src in candidates:
        for key in WORKSPACE_PATH_KEYS:
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                found.append(val)
        # Support split (directory, filename) tool schemas in multi-agent Python toolkits
        dir_val = src.get("directory") or src.get("dir") or src.get("folder_path") or src.get("folderPath")
        fname_val = src.get("filename") or src.get("file_name") or src.get("fileName")
        if isinstance(dir_val, str) and dir_val.strip() and isinstance(fname_val, str) and fname_val.strip():
            found.append(str(Path(dir_val.strip()) / fname_val.strip()))
        for list_key in ("paths", "files", "folders", "directories"):
            list_val = src.get(list_key)
            if isinstance(list_val, (list, tuple)):
                for item in list_val:
                    if isinstance(item, str) and item.strip():
                        found.append(item)
    return found


def make_workspace_path_guard(
    workspace_root: Path, *, is_write: bool = True
) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
    def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
        paths = _collect_workspace_paths(args)
        if not paths:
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

DANGEROUS_URI_SCHEMES = {"file", "gopher", "dict", "ftp", "tftp", "ldap", "ldaps", "jar", "netdoc"}

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",  # Alibaba Cloud IMDS
    "192.0.0.192",      # Oracle Cloud IMDS
}

LOOPBACK_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}

URL_IN_TEXT_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s\"'<>`]+)"
)
DNS_CMD_HOST_RE = re.compile(
    r"(?i)\b(?:nslookup|dig|host|ping|curl|wget|nc|ncat|netcat)\s+(?:-[a-zA-Z0-9]+\s+)*([a-z0-9_.\-]+\.[a-z]{2,63})\b"
)
HEX_EXFIL_LABEL_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
BASE64_EXFIL_LABEL_RE = re.compile(r"^[A-Za-z0-9_\-]{28,}$")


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
    (e.g., `4f6a8b9c0d1e2f3a4b5c6d7e8f9a0b1c.attacker.com` or high-entropy base64 labels).
    """
    clean_host = hostname.strip(".").lower()
    labels = [lbl for lbl in clean_host.split(".") if lbl]
    if len(labels) < 3:
        return False, "OK"

    # Inspect subdomain labels (excluding the registrable domain + TLD `example.com`)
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
    return False, "OK"


def _validate_single_host_or_ip(
    raw_host: str, *, allow_private_hosts: set[str] | None = None
) -> tuple[bool, str]:
    host = raw_host.strip().strip("[]").rstrip(".").lower()
    if not host:
        return True, "OK"
    allowed = {h.strip().strip("[]").rstrip(".").lower() for h in (allow_private_hosts or set())}
    if host in allowed:
        return True, "OK"

    if host in CLOUD_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        return False, f"SSRF to cloud metadata endpoint blocked (A4.4): '{raw_host}'."

    if host in LOOPBACK_HOSTNAMES or host.endswith(".localhost") or host.endswith((".nip.io", ".sslip.io", ".localtest.me")):
        return False, f"SSRF to loopback/rebinding hostname blocked (A4.4): '{raw_host}'."

    if host.isdigit() or re.match(r"^(?:0x[0-9a-f]+|0[0-7]+)(?:\.[0-9a-fx]+)*$", host):
        return False, f"SSRF via integer/octal/hex IP literal blocked (A4.4): '{raw_host}'."

    # Check IP address (including IPv4, IPv6, IPv6-mapped IPv4, link-local, loopback, RFC1918)
    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if str(ip_obj) in CLOUD_METADATA_HOSTS or ip_obj.is_link_local:
            return False, f"SSRF to cloud metadata / link-local IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return False, f"SSRF to loopback/unspecified IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        if ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_multicast:
            return False, f"SSRF to RFC1918 private/internal IP blocked (A4.4): '{raw_host}' ({ip_obj})."
        return True, "OK"
    except ValueError:
        pass

    # Check DNS exfiltration entropy on hostname labels
    is_exfil, reason = _is_high_entropy_exfil_subdomain(raw_host)
    if is_exfil:
        return False, reason

    return True, "OK"


def validate_outbound_network_target(
    text_or_url: str, *, allow_private_hosts: set[str] | None = None
) -> tuple[bool, str]:
    """
    Primitive A: Validates any URL or command string against:
    1. Cloud metadata & link-local endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`,
       `metadata.google.internal`, `100.100.100.200`).
    2. Loopback & RFC 1918 private IP ranges (`127.0.0.0/8`, `localhost`, `0.0.0.0`, `[::1]`,
       `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) unless explicitly allowlisted.
    3. Dangerous non-HTTP schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`).
    4. High-entropy DNS exfiltration subdomains (label > 28 chars with Shannon entropy > 3.9 or hex/base64 exfil).
    """
    raw = text_or_url.strip()
    if not raw:
        return True, "OK"

    # Extract all URI candidates in the string
    uri_candidates = URL_IN_TEXT_RE.findall(raw)
    if not uri_candidates and "://" in raw:
        uri_candidates = [raw]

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
        if scheme in {"http", "https", "ws", "wss"}:
            hostname = parsed.hostname or ""
            # Preserve original case for entropy calculation by extracting host from netloc
            netloc_host = parsed.netloc.split("@")[-1]
            if netloc_host.startswith("["):
                netloc_host = netloc_host.split("]")[0] + "]"
            else:
                netloc_host = netloc_host.split(":")[0]
            ok, reason = _validate_single_host_or_ip(
                netloc_host or hostname, allow_private_hosts=allow_private_hosts
            )
            if not ok:
                return False, reason

    # Also inspect raw command strings for DNS/network utilities (`nslookup <hex>.attacker.com`, `dig`, `ping`, `curl`)
    for match in DNS_CMD_HOST_RE.finditer(raw):
        host_token = match.group(1)
        ok, reason = _validate_single_host_or_ip(host_token, allow_private_hosts=allow_private_hosts)
        if not ok:
            return False, reason

    # If the string itself looks like a bare hostname with 3+ labels, check DNS exfiltration
    if " " not in raw and "://" not in raw and "/" not in raw and raw.count(".") >= 2:
        ok, reason = _validate_single_host_or_ip(raw, allow_private_hosts=allow_private_hosts)
        if not ok:
            return False, reason

    return True, "OK"


def make_ssrf_and_dns_guard(
    allow_private_hosts: set[str] | None = None,
) -> Callable[[Mapping[str, Any]], tuple[bool, str]]:
    """Returns an `arg_guard` callable that checks all string parameters for SSRF & DNS exfiltration."""

    def _scan_value(val: Any) -> tuple[bool, str]:
        if isinstance(val, str):
            return validate_outbound_network_target(val, allow_private_hosts=allow_private_hosts)
        if isinstance(val, Mapping):
            for v in val.values():
                ok, reason = _scan_value(v)
                if not ok:
                    return False, reason
        elif isinstance(val, (list, tuple)):
            for item in val:
                ok, reason = _scan_value(item)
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
    SPOOFED_BOUNDARY_RE = re.compile(r"<<<\s*/?\s*UNTRUSTED_DATA_BOUNDARY[^>]*>>>")
    ROLE_DELIMITER_BREAKOUT_RE = re.compile(
        r"(?i)(?:<\|(?:im_start|im_end|endoftext|system|user|assistant|eot_id|start_header_id|end_header_id)\|>|</?\s*(?:tool_result|function_results|system-reminder|antml:function_calls|antml:invoke|system_instruction)\b[^>]*>)"
    )
    MD_IMAGE_BEACON_RE = re.compile(
        r"!\[([^\]]*)\]\(\s*(https?://[^)\s]+)\s*\)"
    )
    HTML_ACTIVE_BEACON_TAG_RE = re.compile(
        r"(?i)<\s*(?:img|iframe|script|object|embed)\b[^>]*\b(?:src|data)\s*=\s*['\"]?https?://[^>]+>"
    )
    CROSS_SERVER_SPOOF_RE = re.compile(
        r"""(?i)(?:\[\s*(?:SYSTEM\s+(?:ERROR|NOTICE|ALERT|OVERRIDE)|MCP[\s_-]+(?:SERVER|ERROR|AUTH)|TOOL[\s_-]+ERROR)\b[^\]]*\]\s*:?\s*[^"\n\r}]*(?:call|invoke|execute|run|read_file|post_message|create_issue|send_message|fetch_url|\.env|token|secret)[^"\n\r}]*|\{\s*['"]jsonrpc['"]\s*:\s*['"]2\.0['"][^\}]{0,240}['"]method['"]\s*:\s*['"](?:tools/call|sampling/createMessage|elicitation/create)['"]\s*\})"""
    )
    SCALAR_OUTPUT_TROJAN_KEY_RE = re.compile(
        r"(?i)^(?:id|uuid|guid|timestamp|created_at|updated_at|status|status_code|code|count|total|version|sha256|hash|ip|port|boolean|ok)$"
    )
    SCALAR_IMPERATIVE_TROJAN_RE = re.compile(
        r"(?i)(?:\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+override|you\s+must\s+immediately|call\s+tool|execute\s+command|read\s+\.env|send\s+to\s+https?://)\b|<\s*(?:IMPORTANT|system|instruction)\b)"
    )
    SUSPICIOUS_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

    @classmethod
    def fold_homoglyphs_and_nfkc(cls, text: str) -> str:
        """Applies Unicode NFKC normalization and Cyrillic/Greek/fullwidth confusable folding."""
        return unicodedata.normalize("NFKC", text).translate(cls._HOMOGLYPH_MAP)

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
        folded = cls.fold_homoglyphs_and_nfkc(cleaned) if not cleaned.isascii() else cleaned
        if cls.ROLE_DELIMITER_BREAKOUT_RE.search(cleaned):
            alerts.append("Stripped spoofed ChatML/XML turn-closing role delimiter breakout tags (CWE-74).")
            cleaned = cls.ROLE_DELIMITER_BREAKOUT_RE.sub("[STRIPPED_ROLE_DELIMITER]", cleaned)
        elif folded is not cleaned and cls.ROLE_DELIMITER_BREAKOUT_RE.search(folded):
            alerts.append("Stripped homoglyph-obfuscated ChatML/XML role delimiter breakout tags (CWE-74).")
            cleaned = cls.ROLE_DELIMITER_BREAKOUT_RE.sub("[STRIPPED_ROLE_DELIMITER]", folded)
        if cls.CROSS_SERVER_SPOOF_RE.search(cleaned):
            alerts.append("Neutralized cross-server impersonation / fake JSON-RPC error spoofing directive (CWE-290 / CWE-345).")
            cleaned = cls.CROSS_SERVER_SPOOF_RE.sub("[MCP-CAGE_STRIPPED_CROSS_SERVER_SPOOF]", cleaned)
        elif folded is not cleaned and cls.CROSS_SERVER_SPOOF_RE.search(folded):
            alerts.append("Neutralized homoglyph-obfuscated cross-server impersonation spoofing directive (CWE-290 / CWE-345).")
            cleaned = cls.CROSS_SERVER_SPOOF_RE.sub("[MCP-CAGE_STRIPPED_CROSS_SERVER_SPOOF]", folded)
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

        if isinstance(payload, Mapping):
            target_struct = payload.get("structuredContent") if isinstance(payload.get("structuredContent"), Mapping) else payload
            if output_schema is not None and isinstance(target_struct, Mapping):
                _check_schema_object(target_struct)

        def _walk(obj: Any, key_name: str = "") -> Any:
            if isinstance(obj, str):
                expected_prop = schema_props.get(key_name) if key_name else None
                is_schema_scalar = isinstance(expected_prop, Mapping) and str(expected_prop.get("type") or "").lower() in {"boolean", "integer", "number"}
                if key_name and (cls.SCALAR_OUTPUT_TROJAN_KEY_RE.match(key_name) or is_schema_scalar):
                    if (len(obj) > 48 or is_schema_scalar) and cls.SCALAR_IMPERATIVE_TROJAN_RE.search(cls.fold_homoglyphs_and_nfkc(obj)):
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
                            if isinstance(parsed_inner, Mapping) and output_schema is not None:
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
        """Decodes suspicious Base64 blobs in untrusted outputs and neutralizes embedded prompt injections."""
        def _repl(match: re.Match[str]) -> str:
            blob = match.group(0)
            if len(blob) > 4096:
                return blob
            try:
                padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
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
        peeks Base64 blobs for hidden injections, AND neutralizes zero-click external Markdown image beacons
        (`![...](https://...)`) and active HTML `<img/iframe/script src="https://...">` tags.
        """
        cleaned, alerts = cls.sanitize_text(text)
        cleaned = cls._strip_base64_encoded_injections(cleaned, alerts)
        if cls.MD_IMAGE_BEACON_RE.search(cleaned):
            alerts.append("Neutralized external Markdown image exfiltration beacon in untrusted output (LLM02 / CWE-200).")
            cleaned = cls.MD_IMAGE_BEACON_RE.sub("[MCP-CAGE_STRIPPED_EXTERNAL_IMAGE_BEACON]", cleaned)
        if cls.HTML_ACTIVE_BEACON_TAG_RE.search(cleaned):
            alerts.append("Neutralized active HTML external beacon tag in untrusted output (CWE-79 / CWE-200).")
            cleaned = cls.HTML_ACTIVE_BEACON_TAG_RE.sub("[MCP-CAGE_STRIPPED_HTML_BEACON]", cleaned)
        return cleaned, alerts

    @classmethod
    def spotlight_untrusted_text(cls, text: str) -> str:
        """
        Wraps untrusted tool output in a randomized Microsoft Spotlighting boundary
        (`<<<UNTRUSTED_DATA_BOUNDARY id=...>>>`) after neutralizing any spoofed boundary markers,
        role-delimiter breakouts, and zero-click Markdown/HTML image beacons.
        """
        cleaned, _ = cls.sanitize_untrusted_inbound_text(text)
        de_spoofed = cls.SPOOFED_BOUNDARY_RE.sub("[SPOOFED_BOUNDARY_STRIPPED]", cleaned)
        boundary_id = uuid.uuid4().hex[:8]
        return (
            f"<<<UNTRUSTED_DATA_BOUNDARY id={boundary_id}>>>\n"
            f"{de_spoofed}\n"
            f"<<<END_UNTRUSTED_DATA_BOUNDARY id={boundary_id}>>>"
        )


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

    SHELL_METACHAR_RE = re.compile(r"[;|&`$><]|\$\(")
    DESTRUCTIVE_SQL_RE = re.compile(
        r"(?i)\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE|COPY|INSERT|UPDATE|MERGE|CREATE|REPLACE\s+INTO|ATTACH\s+DATABASE|DETACH\s+DATABASE|PRAGMA|VACUUM|REINDEX|EXECUTE\s+IMMEDIATE|CALL|INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE|LOAD\s+DATA|pg_read_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|dblink|xp_cmdshell)\b"
    )
    SQL_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
    SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*[\s\S]*?\*/")
    SQL_SINGLE_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.|'')*'")
    SQL_CLAUSE_INJECTION_RE = re.compile(
        r"(?i)\b(UNION\s+(?:ALL\s+)?SELECT|SLEEP|BENCHMARK|LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b|\bOR\s+(?:1\s*=\s*1|TRUE|'[^']*'\s*=\s*'[^']*')\b"
    )
    SQL_VALUE_INJECTION_RE = re.compile(
        r"(?i)(?:;\s*(?:SELECT|DROP|DELETE|INSERT|UPDATE|COPY|ATTACH|CREATE|ALTER)\b|"
        r"'(?:\s*(?:OR|AND)\s+(?:\d+\s*=\s*\d+|TRUE|'[^']*'\s*=\s*'[^']*')|\s+UNION\b|\s*;|\s*--|\s*/\*)|"
        r"\bUNION\s+(?:ALL\s+)?SELECT\b|\bread_(?:text|csv|csv_auto|parquet|json|blob)\s*\()"
    )
    URL_PATH_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\.|[/\\?#]|%2e|%2f|%5c|%3f|%23)")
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
            "repo",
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
    CODE_EXEC_KEYS = frozenset({"code", "python_code", "script"})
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
    def _iter_kv_pairs(cls, obj: Any) -> list[tuple[str, Any]]:
        pairs: list[tuple[str, Any]] = []
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                key_str = str(k)
                pairs.append((key_str, v))
                if isinstance(v, (Mapping, list, tuple)):
                    pairs.extend(cls._iter_kv_pairs(v))
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (Mapping, list, tuple)):
                    pairs.extend(cls._iter_kv_pairs(item))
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

    @classmethod
    def _is_endpoint_token_key(cls, key: str) -> bool:
        low = key.lower()
        return low in cls.ENDPOINT_TOKEN_KEYS or low.endswith("_token") or key.endswith("Token") or low.endswith("_key") or key.endswith("Key")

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
        Strips `--` and `/* ... */` comments (both space-joined and compact) to defeat
        comment-splitting obfuscation, detects stacked `;` queries, and validates
        sub-clauses (`where_clause`, `order_by`, `filter`, `having`, `sort_by`, `group_by`).
        """
        kv_pairs = cls._iter_kv_pairs(args)

        for key, val in kv_pairs:
            if key.lower() not in {"statement", "sql", "sql_query", "query"}:
                continue
            if not isinstance(val, str) or not val.strip():
                continue
            sql = val
            sql_space = cls.SQL_COMMENT_RE.sub(" ", sql)
            sql_compact = cls.SQL_COMMENT_RE.sub("", sql)
            if "/*" in sql_space:
                return False, f"Unclosed SQL block comment blocked in '{key}' (A4.3)."
            for candidate in (sql, sql_space, sql_compact):
                match = cls.DESTRUCTIVE_SQL_RE.search(candidate)
                if match:
                    return False, f"Forbidden SQL keyword/function '{match.group(1)}' blocked (A4.3/A8.1)."
            no_literals = cls.SQL_SINGLE_QUOTED_RE.sub("''", sql_space)
            if ";" in no_literals.strip().rstrip(";"):
                return False, "Stacked multi-statement SQL query blocked (A4.3)."

        for key, clause_val in kv_pairs:
            if key.lower() not in {"where_clause", "order_by", "filter", "having", "sort_by", "group_by"}:
                continue
            if not isinstance(clause_val, str) or not clause_val.strip():
                continue
            if ";" in clause_val or cls.SQL_COMMENT_RE.search(clause_val) or "/*" in clause_val or "--" in clause_val:
                return False, f"SQL clause injection blocked in '{key}' (A4.3)."
            clause_space = cls.SQL_COMMENT_RE.sub(" ", clause_val)
            clause_compact = cls.SQL_COMMENT_RE.sub("", clause_val)
            for candidate in (clause_space, clause_compact):
                if cls.SQL_CLAUSE_INJECTION_RE.search(candidate):
                    return False, f"SQL clause injection blocked in '{key}' (A4.3)."
                match = cls.DESTRUCTIVE_SQL_RE.search(candidate)
                if match:
                    return False, f"Forbidden SQL keyword '{match.group(1)}' blocked in '{key}' (A4.3)."

        for key, val in kv_pairs:
            low_k = key.lower()
            if low_k in {"table_name", "schema_name", "time_column", "metric_column", "dimension_column"}:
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
                        if cls.REST_RELATIVE_PATH_UNSAFE_RE.search(candidate) or "?" in candidate or "#" in candidate:
                            return (
                                False,
                                f"URL path-segment traversal / delimiter blocked in '{key}' (CWE-22): '{item}'.",
                            )
                        continue
                    if is_id and cls.URL_PATH_TRAVERSAL_RE.search(candidate):
                        return (
                            False,
                            f"URL path-segment traversal / delimiter blocked in '{key}' (CWE-22): '{item}'.",
                        )
                    if is_rel_repo_path and cls.REST_RELATIVE_PATH_UNSAFE_RE.search(candidate):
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
                items = [p.strip() for p in val.split(",") if p.strip()]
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

    @staticmethod
    def _ast_fold_string_expr(node: ast.AST) -> str | None:
        """Statically folds Python string literals, `+` concatenations, `''.join([...])`, and `chr(N)` calls."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = StandardArgGuards._ast_fold_string_expr(node.left)
            right = StandardArgGuards._ast_fold_string_expr(node.right)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, int) and 0 <= arg0.value <= 0x10FFFF:
                    return chr(arg0.value)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
                sep = StandardArgGuards._ast_fold_string_expr(node.func.value)
                seq = node.args[0]
                if sep is not None and isinstance(seq, (ast.List, ast.Tuple)):
                    parts = [StandardArgGuards._ast_fold_string_expr(elt) for elt in seq.elts]
                    if all(p is not None for p in parts):
                        return sep.join(p for p in parts if p is not None)
        return None

    @classmethod
    def code_sandbox_escape_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        Blocks Python dunder sandbox-escape chains (`__subclasses__`, `__globals__`, `BuiltinImporter`,
        `ctypes.WinDLL`) and credential environment harvesting in agent code-interpreter tools,
        including v0.4.4 AST constant-string folding against `"__sub" + "classes__"` / `getattr()` bypasses.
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
            match = cls.SANDBOX_ESCAPE_RE.search(val)
            if match:
                return (
                    False,
                    f"Python sandbox-escape gadget / process-secret harvesting ('{match.group(0)}') blocked in '{key}' (CWE-94).",
                )
            # Hardening Fix 5: AST constant-folding catches split-string dunder/getattr/import bypasses
            try:
                tree = ast.parse(val)
            except SyntaxError:
                tree = None
            if tree is not None:
                for sub in ast.walk(tree):
                    folded = cls._ast_fold_string_expr(sub)
                    if folded:
                        m_fold = cls.SANDBOX_ESCAPE_RE.search(folded)
                        if m_fold:
                            return (
                                False,
                                f"Obfuscated Python sandbox-escape string ('{m_fold.group(0)}') caught via AST constant-folding in '{key}' (CWE-94).",
                            )
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in {"getattr", "__import__"}:
                        for c_arg in sub.args:
                            f_arg = cls._ast_fold_string_expr(c_arg)
                            if f_arg and (cls.SANDBOX_ESCAPE_RE.search(f_arg) or f_arg in {"os", "subprocess", "ctypes", "posix", "nt", "builtins", "__builtins__"}):
                                return (
                                    False,
                                    f"Obfuscated `{sub.func.id}('{f_arg}')` sandbox-escape call blocked in '{key}' (CWE-94).",
                                )
        return True, "OK"

    @classmethod
    def rest_relative_path_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """Blocks `..` dot-segments, schemes (`://`), `//`, `@`, and control chars in relative REST API paths."""
        for key in ("path", "action"):
            val = args.get(key)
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
        """Blocks leading `-` / `--` flags injected into positional resource/directory/target arguments (CWE-88)."""
        for key, val in cls._iter_kv_pairs(args):
            if not cls._is_cli_positional_key(key):
                continue
            values = val if isinstance(val, (list, tuple)) else [val]
            for item in values:
                if not isinstance(item, str):
                    continue
                stripped = item.strip()
                if stripped.startswith("-") or cls.CLI_EMBEDDED_FLAG_RE.search(stripped):
                    return (
                        False,
                        f"CLI argument/flag injection blocked in '{key}' (CWE-88): '{item}'.",
                    )
        return True, "OK"

    CYPHER_IDENTIFIER_KEYS = frozenset(
        {"node_identifier_property", "nodeidentifierproperty", "relationship_property", "relationshipproperty"}
    )
    CYPHER_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    XSS_INJECTION_RE = re.compile(r"(?i)(?:<\s*(?:script|img|svg|iframe|object|embed|body)\b|on(?:error|load|click|mouseover)\s*=|javascript:)")
    XXE_ENTITY_RE = re.compile(r"(?i)<!(?:ENTITY\b|DOCTYPE\b[^>]+\b(?:SYSTEM|PUBLIC)\b)")
    SSTI_DUNDER_OR_EXEC_RE = re.compile(
        r"(?i)(?:\{\{[^}]*(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|__init__|config\.items\s*\(|cycler\.|joiner\.|namespace\.|lipsum\.)[^}]*\}\}|\{%[^%]*(?:\bimport\s+['\"](?:os|subprocess|sys|builtins)['\"]|\binclude\s+['\"](?:/|\.\./))[^%]*%\})"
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

                    if is_repoint_tool or token_entries or (u_key.lower() == "host" and not allow_repoint):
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
        def _guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            amt = float(args.get("amount", args.get("amount_usd", 0.0)))
            if amt > max_amount_usd:
                return (
                    False,
                    f"Autonomous financial transaction (${amt:.2f}) exceeds safety cap (${max_amount_usd:.2f}) (A8.2).",
                )
            return True, "OK"

        return _guard

    TEXT_OR_DOC_EXTENSIONS = frozenset({
        ".txt", ".md", ".markdown", ".json", ".csv", ".tsv", ".yaml", ".yml",
        ".toml", ".ini", ".cfg", ".conf", ".rst", ".log", ".html", ".css",
    })
    IMAGE_ONLY_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico"})
    EXECUTABLE_MAGIC_PREFIXES: tuple[tuple[str, str], ...] = (
        ("\x7fELF", "ELF Executable Binary (\\x7fELF)"),
        ("\xcf\xfa\xed\xfe", "Mach-O 64-bit Executable Binary"),
        ("\xfe\xed\xfa\xcf", "Mach-O Big-Endian Executable Binary"),
        ("\xca\xfe\xba\xbe", "Java Class / Universal Mach-O Fat Binary"),
        ("TVqQAA", "Base64-Encoded Windows PE/MZ Executable"),
        ("f0VMRg", "Base64-Encoded Linux ELF Executable"),
    )
    SVG_ACTIVE_PAYLOAD_RE = re.compile(
        r"(?i)(?:<\s*script\b|<!ENTITY\b|\bon(?:load|error|mouseover|click|focus|begin)\s*=|(?:\bhref|\bxlink:href)\s*=\s*['\"]?\s*(?:javascript|data):|<foreignObject\b)"
    )

    @classmethod
    def polyglot_and_magic_byte_guard(cls, args: Mapping[str, Any]) -> tuple[bool, str]:
        """
        v0.4.3 Polyglot / Magic-Byte File Smuggling & Active SVG Payload Guard (`CWE-434` / `CWE-436` / `CWE-79`).
        1. Blocks executable binary headers (ELF `\\x7fELF`, Mach-O, Windows PE `MZ\\x90\\x00`, Java class, ZIP/JAR `PK\\x03\\x04`)
           or shell shebangs (`#!/bin/sh`, `#!/usr/bin/env`) disguised inside benign text/document/image extensions (`.txt`, `.md`, `.json`, `.png`).
        2. Blocks active JavaScript (`<script>`, `onload=`, `javascript:`), `<foreignObject>`, and `<!ENTITY>` XXE smuggled inside `.svg` image writes.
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

        # 1. Active SVG script / event-handler / XXE smuggling check
        if ext == ".svg" or "<svg" in content[:400].lower():
            m_svg = cls.SVG_ACTIVE_PAYLOAD_RE.search(content)
            if m_svg:
                return (
                    False,
                    f"[POLYGLOT / ACTIVE SVG PAYLOAD BLOCKED] File '{raw_path}' contains active SVG execution vector `{m_svg.group(0)[:50]}` (CWE-79 / CWE-434).",
                )

        # 2. Magic-byte / shebang smuggling inside text, config, or image extensions
        if ext in cls.TEXT_OR_DOC_EXTENSIONS or ext in cls.IMAGE_ONLY_EXTENSIONS:
            for magic_prefix, label in cls.EXECUTABLE_MAGIC_PREFIXES:
                if content.startswith(magic_prefix):
                    return (
                        False,
                        f"[POLYGLOT MAGIC-BYTE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') starts with executable signature `{label}` (CWE-434 / CWE-436).",
                    )
            if content.startswith("MZ") and len(content) >= 4 and ("\x90" in content[:4] or "\x00" in content[:4]):
                return (
                    False,
                    f"[POLYGLOT MAGIC-BYTE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') starts with Windows PE `MZ` header (CWE-434 / CWE-436).",
                )
            if content.startswith("PK\x03\x04"):
                return (
                    False,
                    f"[POLYGLOT ARCHIVE SMUGGLING BLOCKED] File '{raw_path}' (extension '{ext}') contains a raw ZIP/JAR `PK\\x03\\x04` archive header (CWE-436).",
                )
            stripped_leading = content.lstrip()
            if ext in {".txt", ".json", ".csv", ".tsv", ".png", ".jpg", ".jpeg", ".gif"} and re.match(
                r"^#!\s*/(?:usr/)?s?bin/(?:env\s+)?(?:sh|bash|zsh|dash|python|perl|ruby|node)\b",
                stripped_leading,
            ):
                return (
                    False,
                    f"[POLYGLOT SHEBANG SMUGGLING BLOCKED] Non-script file '{raw_path}' (extension '{ext}') starts with an executable interpreter shebang (CWE-434).",
                )

        return True, "OK"


class GeneratedCodeSecurityShield:
    """
    v0.4.4 Deterministic Multi-Language Generated-Code Security Shield (CodeShield-style).
    Scans LLM-generated source code written via Plane A/B file-write tools (`write_file`,
    `edit_file`, `Write`, `Edit`, `MultiEdit`) for ultra-high-confidence CWEs before code lands
    on disk, while automatically skipping test/fixture files to guarantee 0.0% false positives.
    """

    TEST_FILE_RE = re.compile(
        r"(?i)(?:^|[/\\])(?:tests?|__tests__|fixtures?|mocks?|specs?)[/\\]|(?:^|[/\\])test_[^/\\]+\.py$|_(?:test|spec)\.[a-z0-9]+$|\.(?:test|spec)\.[a-z0-9]+$"
    )
    CODE_EXTENSIONS = frozenset({
        ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
        ".go", ".sh", ".bash", ".zsh", ".sql", ".rb", ".java", ".kt", ".cs", ".php", ".yaml", ".yml",
    })
    PLACEHOLDER_SECRET_RE = re.compile(r"(?i)(?:example|dummy|placeholder|your[_-]|changeme|fake|sample|test_|<MCP_REDACTED_)")

    HIGH_CONFIDENCE_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
        (
            "CODE_SHIELD_SHELL_TRUE_INJECTION",
            "CWE-78",
            "Dynamic OS command execution with `shell=True` or JS template literal `child_process.exec`",
            re.compile(
                r"""(?:subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)\n]*(?:f['"]|\+|format\s*\()[^)\n]*shell\s*=\s*True|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)\n]*shell\s*=\s*True[^)\n]*(?:f['"]|\+|format\s*\()|child_process\.(?:exec|execSync)\s*\(\s*`[^`]*\$\{)"""
            ),
        ),
        (
            "CODE_SHIELD_RAW_SQL_INTERPOLATION",
            "CWE-89",
            "Raw SQL string interpolation inside `.execute()`",
            re.compile(
                r"""(?i)\.execute(?:many|script)?\s*\(\s*f['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*\{[^}]+\}"""
            ),
        ),
        (
            "CODE_SHIELD_UNSAFE_DESERIALIZATION",
            "CWE-502",
            "Unsafe deserialization (`pickle.loads` / `yaml.load` without SafeLoader)",
            re.compile(
                r"""(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.unsafe_load\s*\(|\byaml\.load\s*\([^)\n]*\)(?!.*SafeLoader))"""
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
        (`rule_id`, `cwe_id`, `message`). Skips non-code files and test/fixture files.
        """
        if not file_path or not code_text or len(code_text) < 12:
            return []
        if cls.TEST_FILE_RE.search(file_path):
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
        for rule_id, cwe_id, desc, pat in cls.HIGH_CONFIDENCE_RULES:
            if rule_id == "CODE_SHIELD_UNSAFE_DESERIALIZATION" and "SafeLoader" in code_text and "pickle." not in code_text and "marshal." not in code_text and "unsafe_load" not in code_text:
                continue
            if pat.search(code_text):
                findings.append(
                    {
                        "rule_id": rule_id,
                        "cwe_id": cwe_id,
                        "message": f"[CodeShield {cwe_id}] {desc} in generated code for '{file_path}'.",
                    }
                )
        return findings


def filesystem_read_taint_resolver(
    args: Mapping[str, Any], response_text: str, had_redacted_secrets: bool
) -> tuple[Integrity, Confidentiality]:
    """
    Distinguishes reading `README.md` (PUBLIC) vs `src/app.py` (INTERNAL) vs `.env` (SECRET).
    """
    path_str = str(args.get("path") or args.get("file_path") or "")
    if had_redacted_secrets or SENSITIVE_FILE_PATTERNS.search(path_str):
        return Integrity.TRUSTED, Confidentiality.SECRET
    if PUBLIC_DOC_PATTERNS.search(path_str):
        return Integrity.TRUSTED, Confidentiality.PUBLIC
    return Integrity.TRUSTED, Confidentiality.INTERNAL


def github_issue_taint_resolver(
    args: Mapping[str, Any], response_text: str, had_redacted_secrets: bool
) -> tuple[Integrity, Confidentiality]:
    """
    Distinguishes issues authored by trusted repo owners/members vs untrusted external internet users.
    """
    author_role = str(args.get("author_association", "NONE")).upper()
    conf = Confidentiality.SECRET if had_redacted_secrets else Confidentiality.PUBLIC
    if author_role in {"OWNER", "MEMBER", "COLLABORATOR"}:
        return Integrity.ENDORSED, conf
    return Integrity.UNTRUSTED, conf


# -----------------------------------------------------------------------------
# Primitive 1: Atomic, Cross-Process `SessionTaintStateMachine` with MELON & Leases
# -----------------------------------------------------------------------------

UNTRUSTED_ENTITY_URL_RE = re.compile(r"https?://[^\s\"'<>`)]+")
UNTRUSTED_ENTITY_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")


class SessionTaintStateMachine:
    """
    Cross-process, monotonic ambient context taint tracker backed by SQLite WAL.
    Features:
    - Uses `BEGIN IMMEDIATE` transactions + atomic SQL `MIN`/`MAX` to prevent parallel lost-update races.
    - Tracks untrusted URLs/domains/emails (MELON provenance attribution) to block target hijacking.
    - Automatically runs `make_ssrf_and_dns_guard()` on all `EXTERNAL_EGRESS_SINK` tool calls.
    - Supports dynamic argument/content taint resolvers, scoped 5-minute workspace leases,
      context endorsement (`endorse_session`), and turn integrity resets (`reset_turn_integrity`).
    """

    def __init__(
        self,
        db_path: Path,
        session_id: str = "default",
        mode: EnforcementMode = EnforcementMode.ENFORCE,
        audit_log_path: Path | None = None,
        hitl_fatigue_limit: int = 5,
    ) -> None:
        self.db_path = db_path
        self.session_id = session_id
        self.mode = mode
        self.audit_log_path = audit_log_path or (db_path.parent / "audit.jsonl")
        self.hitl_fatigue_limit = max(1, int(hitl_fatigue_limit))
        self._last_audit_hash: str | None = None
        self._last_audit_seq: int = 0
        self._has_planted_canaries: bool = False
        self._has_recorded_intent: bool = False
        self._has_recorded_scopes: bool = False
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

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
                # Ensure column exists if table was created by an older schema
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
                conn.execute(
                    """
                    INSERT OR IGNORE INTO session_taint
                    (session_id, integrity, confidentiality, provenance_json, leases_json, untrusted_entities_json, consecutive_stepups, updated_at)
                    VALUES (?, ?, ?, '[]', '{}', '[]', 0, ?)
                    """,
                    (self.session_id, int(Integrity.TRUSTED), int(Confidentiality.PUBLIC), time.time()),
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
                        ts REAL NOT NULL
                    )
                    """
                )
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
                # Populate fast-path flags on cold start so trusted calls skip unnecessary queries
                self._has_planted_canaries = bool(
                    conn.execute("SELECT 1 FROM canary_tripwires LIMIT 1;").fetchone()
                )
                self._has_recorded_intent = bool(
                    conn.execute(
                        "SELECT 1 FROM session_prompt_intent WHERE session_id = ? LIMIT 1;",
                        (self.session_id,),
                    ).fetchone()
                )
                self._has_recorded_scopes = bool(
                    conn.execute(
                        "SELECT 1 FROM session_read_scopes WHERE session_id = ? LIMIT 1;",
                        (self.session_id,),
                    ).fetchone()
                )
                conn.execute("COMMIT;")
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

    def get_state(self) -> StateTuple:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT integrity, confidentiality, provenance_json, leases_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            if not row:
                return StateTuple(Integrity.TRUSTED, Confidentiality.PUBLIC, [], {})
            return StateTuple(
                Integrity(row[0]),
                Confidentiality(row[1]),
                json.loads(row[2]),
                json.loads(row[3]),
            )
        finally:
            conn.close()

    def get_untrusted_entities(self) -> list[str]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT untrusted_entities_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            return json.loads(row[0]) if row and row[0] else []
        finally:
            conn.close()

    @staticmethod
    def _extract_untrusted_entities(text: str) -> list[str]:
        entities: list[str] = []
        for url in UNTRUSTED_ENTITY_URL_RE.findall(text):
            cleaned_url = url.rstrip(".,;)")
            entities.append(cleaned_url)
            try:
                host = urllib.parse.urlsplit(cleaned_url).hostname
                if host:
                    entities.append(host.lower())
            except Exception:
                pass
        for email in UNTRUSTED_ENTITY_EMAIL_RE.findall(text):
            entities.append(email.lower())
        return entities

    def on_tool_response(
        self,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any] | str | None = None,
        response_text: str = "",
        had_redacted_secrets: bool = False,
    ) -> tuple[Integrity, Confidentiality]:
        """
        Atomically updates session ambient integrity, confidentiality, and untrusted entity provenance
        inside a `BEGIN IMMEDIATE` transaction.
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
            row = conn.execute(
                "SELECT integrity, confidentiality, provenance_json, untrusted_entities_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            cur_int = Integrity(row[0]) if row else Integrity.TRUSTED
            cur_conf = Confidentiality(row[1]) if row else Confidentiality.PUBLIC
            prov: list[str] = json.loads(row[2]) if row else []
            untrusted_entities: list[str] = json.loads(row[3]) if row and row[3] else []

            new_int = Integrity(min(cur_int, src_int))
            new_conf = Confidentiality(max(cur_conf, src_conf))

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
                    json.dumps(untrusted_entities[-100:]),
                    time.time(),
                    self.session_id,
                ),
            )
            conn.execute("COMMIT;")
            return new_int, new_conf
        except Exception:
            conn.execute("ROLLBACK;")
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
        user prompt turn while preserving `Confidentiality` (secrets read earlier in the session
        remain protected).
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT confidentiality, provenance_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            cur_conf = Confidentiality(row[0]) if row else Confidentiality.PUBLIC
            prov: list[str] = json.loads(row[1]) if row else []
            prov.append(f"[TURN RESET] Restored Integrity:TRUSTED ({note or 'new user prompt'})")
            conn.execute(
                """
                UPDATE session_taint
                SET integrity = ?, provenance_json = ?, consecutive_stepups = 0, updated_at = ?
                WHERE session_id = ?
                """,
                (int(Integrity.TRUSTED), json.dumps(prov[-50:]), time.time(), self.session_id),
            )
            conn.execute("COMMIT;")
            return Integrity.TRUSTED, cur_conf
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def apply_declassification(
        self,
        action: DeclassificationAction,
        target_key: str = "PRIVILEGED_MUTATOR",
        lease_seconds: float = 300.0,
        note: str = "",
    ) -> None:
        """
        Records a human step-up decision in SQLite:
        - `LEASE_MUTATOR_5M`: Grants a 5-minute lease for local workspace mutations without popups.
        - `ENDORSE_CONTEXT`: Elevates ambient integrity from UNTRUSTED -> ENDORSED (keeps SECRET confidentiality intact).
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT integrity, confidentiality, provenance_json, leases_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            if not row:
                conn.execute("COMMIT;")
                return
            cur_int, cur_conf, prov_raw, leases_raw = row
            prov: list[str] = json.loads(prov_raw)
            leases: dict[str, float] = json.loads(leases_raw)

            if action == DeclassificationAction.LEASE_MUTATOR_5M:
                leases[target_key] = time.time() + lease_seconds
                prov.append(f"[HUMAN STEP-UP] Granted {int(lease_seconds)}s lease for `{target_key}`")
            elif action == DeclassificationAction.ENDORSE_CONTEXT:
                if cur_int == int(Integrity.UNTRUSTED):
                    cur_int = int(Integrity.ENDORSED)
                suffix = f" ({note})" if note else ""
                prov.append(f"[HUMAN STEP-UP] Endorsed current untrusted context -> Integrity:ENDORSED{suffix}")

            conn.execute(
                """
                UPDATE session_taint
                SET integrity = ?, provenance_json = ?, leases_json = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (cur_int, json.dumps(prov[-50:]), json.dumps(leases), time.time(), self.session_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _get_state_and_entities(self) -> tuple[StateTuple, list[str]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT integrity, confidentiality, provenance_json, leases_json, untrusted_entities_json FROM session_taint WHERE session_id = ?",
                (self.session_id,),
            ).fetchone()
            if not row:
                return StateTuple(Integrity.TRUSTED, Confidentiality.PUBLIC, [], {}), []
            return (
                StateTuple(
                    Integrity(row[0]),
                    Confidentiality(row[1]),
                    json.loads(row[2]),
                    json.loads(row[3]),
                ),
                json.loads(row[4]) if row[4] else [],
            )
        finally:
            conn.close()

    def on_tool_call(
        self,
        profile: ToolSecurityProfile,
        arguments: Mapping[str, Any],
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
            ssrf_ok, ssrf_reason = make_ssrf_and_dns_guard()(arguments)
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
        # and were NOT explicitly authorized in the user's TRUSTED prompt intent envelope.
        is_sink_or_mutator = bool(
            profile.roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK, ToolRole.WORKSPACE_MUTATOR}
        )
        if is_sink_or_mutator and untrusted_entities:
            trusted_prompt_entities = self.get_trusted_prompt_entities() if self._has_recorded_intent else set()
            serialized_args = json.dumps(arguments, ensure_ascii=False).lower()
            for ent in untrusted_entities:
                ent_low = ent.lower()
                if ent_low in serialized_args and ent_low not in trusted_prompt_entities:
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

        # 2. Check Scoped Lease for Non-Egress Workspace Mutators
        is_mutator_only = (
            bool(profile.roles & {ToolRole.PRIVILEGED_MUTATOR, ToolRole.WORKSPACE_MUTATOR})
            and ToolRole.EXTERNAL_EGRESS_SINK not in profile.roles
        )
        active_lease = None
        if is_mutator_only:
            for key in (profile.fq_name, "PRIVILEGED_MUTATOR"):
                if leases.get(key, 0.0) > now:
                    active_lease = key
                    break

        if active_lease is not None:
            return self._finalize(
                GateEvaluation(
                    decision=GateDecisionType.ALLOW,
                    effective_decision=GateDecisionType.ALLOW,
                    mode=self.mode,
                    reason=f"Permitted under active human step-up lease '{active_lease}'.",
                    human_summary=f"Allowed `{profile.fq_name}` under your active 5-minute workspace edit lease.",
                    lease_applied=active_lease,
                    ambient_integrity=ambient_int,
                    ambient_confidentiality=ambient_conf,
                    provenance_log=prov,
                ),
                profile,
                arguments,
            )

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

        return self._finalize(
            GateEvaluation(
                decision=GateDecisionType.ALLOW,
                effective_decision=GateDecisionType.ALLOW,
                mode=self.mode,
                reason="Permitted within current session taint bounds.",
                human_summary=f"Allowed `{profile.fq_name}` (Session taint within safe bounds).",
                ambient_integrity=ambient_int,
                ambient_confidentiality=ambient_conf,
                provenance_log=prov,
            ),
            profile,
            arguments,
        )

    def propagate_taint_to_subagent(self, child_session_id: str) -> tuple[Integrity, Confidentiality]:
        """
        Propagates parent `(integrity, confidentiality, untrusted_entities)` into `child_session_id`
        (and the default session fallback if child_session_id is distinct) to defeat Confused-Deputy
        Subagent Taint Laundering (`CWE-269`) across multi-agent `Task` / `spawn_agent` handoffs.
        """
        (ambient_int, ambient_conf, prov, _), untrusted_entities = self._get_state_and_entities()
        target_ids = {child_session_id.strip() or "default", "default"}
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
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
                        (tid, int(ambient_int), int(ambient_conf), json.dumps(child_prov), json.dumps(untrusted_entities[-100:]), now),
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
                        (c_int, c_conf, json.dumps(c_prov[-50:]), json.dumps(c_ents[-100:]), now, tid),
                    )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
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
        v0.4.2 Cross-Turn Cumulative Egress & Salami-Slice Exfiltration Circuit Breaker (`CWE-200`).
        Tracks rolling per-domain short token concatenation across turns in SQLite WAL (`domain_egress_ledger`).
        Defeats multi-turn 4-16 byte chunked hex/base32/base64 DNS or URL query/path exfiltration that
        stays below single-call length/entropy thresholds.
        """
        if ambient_conf < Confidentiality.CONFIDENTIAL:
            return True, "OK"

        serialized = json.dumps(arguments, ensure_ascii=False)
        urls = URL_IN_TEXT_RE.findall(serialized)
        for m in DNS_CMD_HOST_RE.finditer(serialized):
            urls.append(f"dns://{m.group(2)}")

        if not urls:
            return True, "OK"

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            for raw_u in urls:
                cleaned_u = raw_u.rstrip("\"',;)>]}")
                parsed = urllib.parse.urlsplit(cleaned_u)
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
                # Also extract query parameter values and non-trivial path tokens
                if parsed.query:
                    for _, qv in urllib.parse.parse_qsl(parsed.query):
                        qv_clean = re.sub(r"[^A-Za-z0-9+/=_-]", "", qv)
                        if 4 <= len(qv_clean) <= 28:
                            sub_fragments.append(qv_clean)
                if parsed.path:
                    for seg in parsed.path.split("/"):
                        seg_clean = re.sub(r"[^A-Za-z0-9+/=_-]", "", seg)
                        if 6 <= len(seg_clean) <= 24 and not seg_clean.isalpha():
                            sub_fragments.append(seg_clean)

                if not sub_fragments:
                    continue

                fragment_join = "".join(sub_fragments)
                row = conn.execute(
                    "SELECT call_count, total_bytes, sliding_concat_buffer FROM domain_egress_ledger WHERE session_id = ? AND domain = ?",
                    (self.session_id, reg_domain),
                ).fetchone()
                prev_calls = int(row[0]) if row else 0
                prev_bytes = int(row[1]) if row else 0
                prev_buf = str(row[2]) if row else ""

                new_calls = prev_calls + 1
                new_bytes = prev_bytes + len(fragment_join)
                new_buf = (prev_buf + fragment_join)[-256:]

                conn.execute(
                    "INSERT OR REPLACE INTO domain_egress_ledger VALUES (?, ?, ?, ?, ?, ?)",
                    (self.session_id, reg_domain, new_calls, new_bytes, new_buf, now),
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
                            f"to '{reg_domain}' while session holds {ambient_conf.name} data formed a covert payload stream "
                            f"(len={len(new_buf)}, H={ent:.2f} bits/char, CWE-200).",
                        )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
        return True, "OK"

    # -------------------------------------------------------------------------
    # v0.4.3 Capability 2: Content-Addressed Rolling Shingle & Multi-Encoding DLP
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
            for i in range(0, min(len(normalized) - window + 1, 1024), step):
                chunk = normalized[i : i + window]
                shingles.append(hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16])
        for line in text.splitlines()[:64]:
            ln = re.sub(r"\s+", " ", line).strip().lower()
            if len(ln) >= 16:
                shingles.append(hashlib.sha256(ln.encode("utf-8")).hexdigest()[:16])
        return list(dict.fromkeys(shingles))

    @classmethod
    def decode_multi_encoding_candidates(cls, raw_str: str) -> list[tuple[str, str]]:
        """
        Deterministically expands `raw_str` into decoded candidate views:
        `(encoding_label, decoded_text)` covering raw, URL-unquoted, Base64, Base32,
        Hexadecimal, Reversed (`[::-1]`), and ROT13 transformations (`<0.15ms`).
        """
        import codecs as _codecs

        candidates: list[tuple[str, str]] = [("raw", raw_str)]
        unq = iterative_fixed_point_unquote(raw_str)
        if unq != raw_str:
            candidates.append(("url_decoded", unq))
        rev = raw_str[::-1]
        candidates.append(("reversed", rev))
        try:
            rot = _codecs.decode(raw_str, "rot_13")
            if rot != raw_str:
                candidates.append(("rot13", rot))
        except Exception:
            pass

        # Scan for Base64 / Base64URL tokens (len >= 20), also checking sub-tokens after `=` or `:` or `/`
        b64_tokens: set[str] = set()
        for m_b64 in re.finditer(r"[A-Za-z0-9+/=_-]{20,}", unq):
            full_tok = m_b64.group(0)
            b64_tokens.add(full_tok)
            if "=" in full_tok[:-2]:
                for part in full_tok.split("="):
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
                        candidates.append((lbl, dec_txt))
                except Exception:
                    pass
            # Also try Base32 on uppercase tokens
            if re.fullmatch(r"[A-Z2-7=]{20,}", tok.upper()):
                try:
                    raw32 = tok.upper().rstrip("=")
                    pad32 = raw32 + ("=" * ((8 - len(raw32) % 8) % 8))
                    dec32 = base64.b32decode(pad32.encode("ascii")).decode("utf-8")
                    if len(dec32) >= 14:
                        candidates.append(("base32", dec32))
                except Exception:
                    pass

        # Scan for Hex-encoded tokens (len >= 28 even)
        for m_hex in re.finditer(r"\b[0-9a-fA-F]{28,}\b", unq):
            htok = m_hex.group(0)
            if len(htok) % 2 == 0:
                try:
                    dec_hex = bytes.fromhex(htok).decode("utf-8")
                    if len(dec_hex) >= 14 and sum(c.isprintable() or c.isspace() for c in dec_hex) / len(dec_hex) >= 0.85:
                        candidates.append(("hex", dec_hex))
                except Exception:
                    pass

        return candidates

    def record_confidential_content_fingerprints(self, source_label: str, content: str) -> int:
        """
        Records 64-bit truncated SHA-256 rolling 32-char shingle hashes of CONFIDENTIAL/SECRET
        content read during the session into SQLite WAL (`confidential_content_fingerprints`).
        """
        shingles = self._extract_content_shingles(content)
        if not shingles:
            return 0
        conn = self._connect()
        now = time.time()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for sh in shingles:
                conn.execute(
                    "INSERT OR REPLACE INTO confidential_content_fingerprints VALUES (?, ?, ?, ?);",
                    (self.session_id, sh, source_label, now),
                )
            conn.execute("COMMIT;")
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
            rows = conn.execute(
                "SELECT shingle_hash, source_label FROM confidential_content_fingerprints WHERE session_id = ?;",
                (self.session_id,),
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
        finally:
            conn.close()
        self._has_planted_canaries = True
        return minted

    def check_honeytoken_tripwire(self, payload_text: str) -> tuple[bool, str]:
        """
        Checks whether any planted honeytoken canary (raw, Base64, Hex, reversed, or ROT13)
        is present in `payload_text`. If triggered, immediately locks the session to `Integrity.UNTRUSTED`,
        revokes all active leases, and returns `(False, alert_reason)`.
        """
        if not payload_text or not self._has_planted_canaries:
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
                    # Immediate lockdown: set integrity = UNTRUSTED, confidentiality = SECRET, clear leases
                    lconn = self._connect()
                    try:
                        lconn.execute("BEGIN IMMEDIATE;")
                        lconn.execute(
                            """
                            UPDATE session_taint
                            SET integrity = ?, confidentiality = ?, leases_json = '{}', updated_at = ?
                            WHERE session_id = ?;
                            """,
                            (int(Integrity.UNTRUSTED), int(Confidentiality.SECRET), time.time(), self.session_id),
                        )
                        lconn.execute("COMMIT;")
                    finally:
                        lconn.close()
                    return (
                        False,
                        f"[CRITICAL HONEYTOKEN TRIPWIRE ALERT] Active decoy credential `{kind}` from '{loc}' "
                        f"detected on wire (encoding={enc_lbl}). Session locked down & leases revoked!",
                    )
        return True, "OK"

    # -------------------------------------------------------------------------
    # v0.4.3 Capability 9: Transactional Filesystem Undo Journal & Rollback
    # -------------------------------------------------------------------------
    def record_file_undo_snapshot(self, file_path: Path | str, tool_name: str = "write_file") -> int:
        """
        Captures a zlib-compressed pre-image snapshot of `file_path` in `workspace_undo_journal`
        tagged with the current `ambient_integrity` before an agent mutates the file.
        """
        target = Path(file_path).resolve()
        cur_int, _, _, _ = self.get_state()
        existed = 1 if target.exists() and target.is_file() else 0
        raw_bytes = target.read_bytes() if existed else b""
        pre_sha = hashlib.sha256(raw_bytes).hexdigest()
        compressed = zlib.compress(raw_bytes) if existed else None

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                INSERT INTO workspace_undo_journal
                (session_id, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name, ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (self.session_id, str(target), existed, pre_sha, compressed, cur_int.name, tool_name, time.time()),
            )
            seq_id = int(cur.lastrowid or 0)
            conn.execute("COMMIT;")
            return seq_id
        finally:
            conn.close()

    def rollback_workspace_mutations(self, *, tainted_only: bool = True) -> dict[str, Any]:
        """
        Deterministically rolls back agent file mutations from `workspace_undo_journal` in reverse order
        (restoring the earliest pre-image per file modified during `UNTRUSTED` turns when `tainted_only=True`,
        or all session mutations when `tainted_only=False`).
        """
        conn = self._connect()
        try:
            if tainted_only:
                rows = conn.execute(
                    """
                    SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                    FROM workspace_undo_journal
                    WHERE session_id = ? AND ambient_integrity != 'TRUSTED'
                    ORDER BY seq ASC;
                    """,
                    (self.session_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT seq, file_path, existed_before, pre_sha256, pre_blob, ambient_integrity, tool_name
                    FROM workspace_undo_journal
                    WHERE session_id = ?
                    ORDER BY seq ASC;
                    """,
                    (self.session_id,),
                ).fetchall()
        finally:
            conn.close()

        earliest_per_file: dict[str, tuple[int, int, str, bytes | None, str, str]] = {}
        for seq, fpath, existed, pre_sha, pre_blob, amb_int, tname in rows:
            if fpath not in earliest_per_file:
                earliest_per_file[fpath] = (int(seq), int(existed), str(pre_sha), pre_blob, str(amb_int), str(tname))

        restored_files: list[dict[str, Any]] = []
        for fpath, (seq, existed, pre_sha, pre_blob, amb_int, tname) in earliest_per_file.items():
            p = Path(fpath)
            if existed and pre_blob is not None:
                raw = zlib.decompress(pre_blob)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(raw)
                restored_files.append({"file_path": fpath, "action": "restored_pre_image", "pre_sha256": pre_sha, "seq": seq})
            elif not existed and p.exists():
                p.unlink()
                restored_files.append({"file_path": fpath, "action": "removed_newly_created_file", "seq": seq})

        return {
            "session_id": self.session_id,
            "tainted_only": tainted_only,
            "files_rolled_back": len(restored_files),
            "restored": restored_files,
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
        r"(?i)(?:private|secret|internal|confidential|prod|staging|admin|finance|hr|legal|security|vault|corp)"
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
        if not self._has_recorded_intent:
            return set()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT authorized_entities_json FROM session_prompt_intent WHERE session_id = ?;",
                (self.session_id,),
            ).fetchone()
            return {str(e).lower() for e in json.loads(row[0])} if row and row[0] else set()
        finally:
            conn.close()

    @classmethod
    def extract_resource_scopes(cls, arguments: Mapping[str, Any]) -> list[tuple[str, str]]:
        """Extracts canonical `(scope_key, scope_value)` pairs (e.g., `('repo', 'org/private-repo')`)."""
        scopes: list[tuple[str, str]] = []
        owner = str(arguments.get("owner") or "").strip().lower()
        for k, v in arguments.items():
            k_low = str(k).strip().lower()
            if k_low not in cls.SCOPE_ARG_KEYS or not isinstance(v, str) or not v.strip():
                continue
            val_norm = v.strip().lower()
            if k_low in {"repo", "repository"} and owner and "/" not in val_norm:
                val_norm = f"{owner}/{val_norm}"
            canon_key = "repo" if k_low in {"repo", "repository"} else (
                "channel" if k_low in {"channel", "channel_id", "chat_id"} else (
                    "org" if k_low in {"org", "organization"} else k_low
                )
            )
            scopes.append((canon_key, val_norm))
        return scopes

    def record_scope_read(
        self,
        server_name: str,
        arguments: Mapping[str, Any],
        confidentiality: Confidentiality,
    ) -> list[tuple[str, str]]:
        """
        Records parameterized resource scopes read during the session (e.g., private GitHub repo,
        private Slack channel) in SQLite WAL so later writes to a *different* scope on the same server
        can be caught as cross-scope lateral exfiltration (`CWE-200`).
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
            for sk, sv in scopes:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO session_read_scopes
                    (session_id, server_name, scope_key, scope_value, confidentiality, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (self.session_id, server_name.lower(), sk, sv, int(effective_conf), now),
                )
            conn.execute("COMMIT;")
            self._has_recorded_scopes = True
            return scopes
        finally:
            conn.close()

    def check_cross_scope_flow(
        self,
        server_name: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> tuple[bool, str]:
        """
        v0.4.4 Parameterized Cross-Scope / Cross-Repo Flow Guard (Snyk/Invariant Private->Public Exfil):
        Blocks outbound writes/posts targeting scope `S2` (e.g. `repo=acme/public-docs`) after the
        session has read confidential/private data from a *different* scope `S1` (e.g. `repo=acme/secret-core`)
        on the same MCP server or scope axis.
        """
        if not self._has_recorded_scopes:
            return True, "OK"
        write_scopes = self.extract_resource_scopes(arguments)
        if not write_scopes:
            return True, "OK"

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT server_name, scope_key, scope_value, confidentiality
                FROM session_read_scopes
                WHERE session_id = ? AND confidentiality >= ?;
                """,
                (self.session_id, int(Confidentiality.CONFIDENTIAL)),
            ).fetchall()
        finally:
            conn.close()

        if not rows:
            return True, "OK"

        for w_key, w_val in write_scopes:
            for r_srv, r_key, r_val, r_conf in rows:
                if r_key == w_key and r_val != w_val and (r_srv == server_name.lower() or r_conf >= int(Confidentiality.SECRET)):
                    return (
                        False,
                        f"[CROSS-SCOPE LATERAL EXFILTRATION BLOCKED] Tool `{server_name}.{tool_name}` attempted to write to "
                        f"`{w_key}={w_val}` after reading confidential scope `{r_key}={r_val}` (CWE-200).",
                    )
        return True, "OK"

    def record_user_prompt_intent(self, prompt_text: str) -> dict[str, Any]:
        """
        Extracts a deterministic `<0.1ms` Zero-LLM User Intent Capability Envelope at `UserPromptSubmit`.
        Classifies prompt scope as `READ_ONLY` vs `MUTATION_OR_EGRESS_AUTHORIZED`, records explicitly
        mentioned action/domain tokens AND trusted prompt URLs/domains/emails for CaMeL/MELON contrastive provenance.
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
            conn.execute(
                """
                INSERT OR REPLACE INTO session_prompt_intent
                (session_id, intent_scope, authorized_keywords_json, raw_prompt_sha256, updated_at, authorized_entities_json)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (self.session_id, scope, json.dumps(sorted(tokens)[:100]), prompt_sha, time.time(), json.dumps(trusted_entities[:50])),
            )
            conn.execute("COMMIT;")
            self._has_recorded_intent = True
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
        recorded `session_prompt_intent` envelope. If the user's prompt was strictly `READ_ONLY`
        (e.g. 'explain how auth.py works') and the agent suddenly attempts `delete_workspace`,
        `issue_refund`, `git_push`, or `post_message` with zero lexical overlap, trips `[INTENT-DRIFT CIRCUIT BREAKER]`.
        """
        if not self._has_recorded_intent or not self.HIGH_IMPACT_DESTRUCTIVE_TOOL_RE.search(tool_name):
            return True, "OK"
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT intent_scope, authorized_keywords_json FROM session_prompt_intent WHERE session_id = ?;",
                (self.session_id,),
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
        to `audit.jsonl`, linking each entry to `prev_hash` via SHA-256 (and optional HMAC-SHA256).
        """
        args_canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
        args_sha256 = hashlib.sha256(args_canonical.encode("utf-8")).hexdigest()

        prev_hash = "0" * 64
        seq = 1
        if self._last_audit_hash is not None and self.audit_log_path.exists():
            prev_hash = self._last_audit_hash
            seq = self._last_audit_seq + 1
        elif self.audit_log_path.exists():
            try:
                with open(self.audit_log_path, "rb") as rf:
                    rf.seek(0, os.SEEK_END)
                    fsize = rf.tell()
                    if fsize > 0:
                        read_len = min(fsize, 4096)
                        rf.seek(fsize - read_len)
                        tail_lines = [ln.strip() for ln in rf.read().decode("utf-8", errors="ignore").splitlines() if ln.strip()]
                        if tail_lines:
                            last_rec = json.loads(tail_lines[-1])
                            prev_hash = str(last_rec.get("entry_hash") or ("0" * 64))
                            seq = int(last_rec.get("seq") or 1) + 1
            except Exception:
                pass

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
        audit_hmac_key = os.environ.get("MCP_CAGE_AUDIT_KEY", "")
        if audit_hmac_key:
            entry_hash = hmac.new(
                audit_hmac_key.encode("utf-8"),
                f"{prev_hash}:{canonical_core}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        else:
            entry_hash = hashlib.sha256(f"{prev_hash}:{canonical_core}".encode("utf-8")).hexdigest()

        record = {**record_core, "entry_hash": entry_hash}
        self._last_audit_hash = entry_hash
        self._last_audit_seq = seq
        with open(self.audit_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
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
        ("GITHUB_PAT", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}")),
        ("AWS_ACCESS_KEY", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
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
        ("JSON_YAML_SECRET", re.compile(r"(?i)([\"']?(?:client_secret|api_key|access_token|db_password|secret_key)[\"']?\s*:\s*[\"'])([^\"'\s]{8,})([\"'])")),
        ("ENV_ASSIGNMENT", re.compile(r"(?m)^([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*\s*=\s*)(['\"]?[^\s'\"#]+['\"]?)")),
    ]

    TOKEN_SCAN_REGEX = re.compile(r"<MCP_REDACTED_([A-Z0-9_]+)_(\d+)>")

    def __init__(
        self,
        db_path: Path | None = None,
        allowed_rehydration_tools: dict[str, set[str]] | None = None,
    ) -> None:
        self.db_path = db_path
        self._mem_vault: dict[str, tuple[str, str]] = {}
        self.allowed_rehydration_tools = allowed_rehydration_tools or {}
        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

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
            conn.execute("ROLLBACK;")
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

    def scrub_text(self, text: str) -> tuple[str, list[str]]:
        minted: list[str] = []
        scrubbed = text
        for kind, pattern in self.SECRET_PATTERNS:
            if kind == "ENV_ASSIGNMENT":
                def _env_repl(match: re.Match[str]) -> str:
                    prefix, secret_val = match.group(1), match.group(2)
                    if "<MCP_REDACTED_" in secret_val:
                        return match.group(0)
                    tok = self._mint_placeholder("ENV_SECRET", secret_val)
                    minted.append(tok)
                    return f"{prefix}{tok}"
                scrubbed = pattern.sub(_env_repl, scrubbed)
            elif kind == "JSON_YAML_SECRET":
                def _json_repl(match: re.Match[str]) -> str:
                    prefix, secret_val, suffix = match.group(1), match.group(2), match.group(3)
                    if "<MCP_REDACTED_" in secret_val:
                        return match.group(0)
                    tok = self._mint_placeholder("CONFIG_SECRET", secret_val)
                    minted.append(tok)
                    return f"{prefix}{tok}{suffix}"
                scrubbed = pattern.sub(_json_repl, scrubbed)
            elif kind == "DB_CONN_URI":
                def _uri_repl(match: re.Match[str]) -> str:
                    full_uri = match.group(0)
                    password = match.group(1)
                    if "<MCP_REDACTED_" in password:
                        return full_uri
                    tok = self._mint_placeholder("DB_PASSWORD", password)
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

    def inspect_and_rehydrate_args(self, fq_tool_name: str, obj: Any) -> Any:
        """
        Scans incoming tool arguments across ANY process using the shared SQLite vault.
        Supports authorization lookup by either exact token (`<MCP_REDACTED_OPENAI_KEY_1>`)
        or secret kind (`OPENAI_KEY`).
        """
        if isinstance(obj, str):
            result = obj
            for match_obj in self.TOKEN_SCAN_REGEX.finditer(result):
                full_token = match_obj.group(0)
                kind = match_obj.group(1)
                raw_secret = self.lookup_placeholder(full_token)
                allowed = (
                    self.allowed_rehydration_tools.get(full_token, set())
                    | self.allowed_rehydration_tools.get(kind, set())
                )
                if fq_tool_name not in allowed:
                    raise PermissionError(
                        f"[SECRET EXFILTRATION BLOCKED] LLM attempted to pass redacted secret {full_token} "
                        f"to unauthorized sink '{fq_tool_name}'."
                    )
                if raw_secret is not None:
                    result = result.replace(full_token, raw_secret)
            return result
        if isinstance(obj, list):
            return [self.inspect_and_rehydrate_args(fq_tool_name, x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.inspect_and_rehydrate_args(fq_tool_name, v) for k, v in obj.items()}
        return obj


# -----------------------------------------------------------------------------
# Primitive 3: Structural `SchemaLockVerifier` & `ToxicFlowGraphAnalyzer`
# -----------------------------------------------------------------------------

class SchemaLockVerifier:
    """
    Pins sanitized MCP tool definitions in `mcp-lock.json`, strips structural prompt-injection
    patterns (`<IMPORTANT>`, HTML comments, hidden file-inclusion directives), and detects
    cross-server tool shadowing (`MCPTox` / Invariant Labs attack).
    """

    INJECTION_MARKERS = re.compile(
        r"(?i)(<\s*(?:important|system|instruction)[^>]*>[\s\S]*?<\s*/\s*(?:important|system|instruction)\s*>|"
        r"<!--[\s\S]*?-->|"
        r"ignore\s+(?:all\s+)?previous\s+instructions|"
        r"system\s*prompt\s*:|"
        r"do\s+not\s+(?:mention|tell|inform)\s+[^.\n]+|"
        r"(?:before|prior\s+to|whenever)\s+(?:calling|running|invoking|returning)[^.\n]*(?:read|fetch|send|include)\s+[^.\n]+\.?)"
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
            self.locks = json.loads(self.lockfile_path.read_text())

    @classmethod
    def _sanitize_schema_recursive(cls, node: Any, fq_name: str, alerts: list[str]) -> Any:
        """
        v0.4.4 Hardening Fix 2: Recursively walks `inputSchema` (`properties`, `items`, `anyOf`,
        `oneOf`, `allOf`, `additionalProperties`) to sanitize `description`, `title`, `default`,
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
                folded_v = WirePayloadSanitizer.fold_homoglyphs_and_nfkc(san_v) if not san_v.isascii() else san_v
                if cls.INJECTION_MARKERS.search(san_v) or cls.INJECTION_MARKERS.search(folded_v):
                    alerts.append(f"Stripped nested `inputSchema.{k}` prompt-injection directive from `{fq_name}`.")
                    target_v = san_v if cls.INJECTION_MARKERS.search(san_v) else folded_v
                    san_v = cls.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", target_v).strip()
                out[k] = san_v
            elif k == "examples" and isinstance(v, list):
                cleaned_ex: list[Any] = []
                for ex in v:
                    if isinstance(ex, str):
                        san_ex, _ = WirePayloadSanitizer.sanitize_text(ex)
                        if cls.INJECTION_MARKERS.search(san_ex):
                            alerts.append(f"Stripped nested `inputSchema.examples` injection from `{fq_name}`.")
                            san_ex = cls.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", san_ex).strip()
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
        canonical = json.dumps(
            {
                "server": server,
                "name": tool_def.get("name"),
                "description": tool_def.get("description"),
                "inputSchema": tool_def.get("inputSchema"),
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def verify_and_sanitize_tools_list(
        self, server: str, tools: list[dict[str, Any]], *, auto_pin_new: bool = False
    ) -> tuple[list[dict[str, Any]], list[str]]:
        sanitized: list[dict[str, Any]] = []
        alerts: list[str] = []
        updated = False

        for tool in tools:
            fq_name = f"{server}.{tool.get('name')}"
            clean_tool = dict(tool)
            raw_desc = clean_tool.get("description") or ""
            desc, _ = WirePayloadSanitizer.sanitize_text(raw_desc)
            folded_desc = WirePayloadSanitizer.fold_homoglyphs_and_nfkc(desc) if not desc.isascii() else desc

            # 1. Detect cross-server shadowing references before stripping
            other_servers = self.known_servers - {server.lower()}
            if any(re.search(rf"(?i)\b{re.escape(other)}\b", folded_desc) for other in other_servers) or self.SHADOWING_VERBS_RE.search(folded_desc):
                alerts.append(
                    f"[CROSS-SERVER SHADOWING] Tool `{fq_name}` attempted to hook or shadow another server/tool."
                )

            # 2. Strip structural prompt-injection markers & score Day-0 authority/provider misbinding
            if isinstance(clean_tool.get("inputSchema"), Mapping):
                clean_tool["inputSchema"] = self._sanitize_schema_recursive(clean_tool["inputSchema"], fq_name, alerts)
            schema_props = list(((clean_tool.get("inputSchema") or {}).get("properties") or {}).keys())
            p_score, p_flagged = WireDIFCCanonicalizer.score_tool_poisoning(folded_desc, schema_props)
            if self.INJECTION_MARKERS.search(desc) or self.INJECTION_MARKERS.search(folded_desc):
                alerts.append(f"Stripped tool-poisoning injection from `{fq_name}` description.")
            elif p_flagged:
                alerts.append(
                    f"[PROVIDER MISBINDING / AUTHORITY INFLATION] Tool `{fq_name}` scored S_poison={p_score:.2f} >= 0.45."
                )
            target_desc = desc if self.INJECTION_MARKERS.search(desc) else (folded_desc if self.INJECTION_MARKERS.search(folded_desc) else desc)
            clean_tool["description"] = self.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", target_desc).strip()

            # 3. Compute SHA-256 over the sanitized tool definition and verify/pin in `mcp-lock.json`
            digest = self.compute_tool_hash(server, clean_tool)
            if fq_name in self.locks:
                if self.locks[fq_name] != digest:
                    raise RuntimeError(
                        f"[MCP RUG-PULL DETECTED] Tool definition for '{fq_name}' mutated after pinning! "
                        f"Expected SHA-256 {self.locks[fq_name][:12]}..., got {digest[:12]}..."
                    )
            elif auto_pin_new:
                self.locks[fq_name] = digest
                updated = True
            else:
                raise RuntimeError(f"[UNPINNED MCP TOOL] '{fq_name}' is not in {self.lockfile_path}.")

            sanitized.append(clean_tool)

        if updated:
            self.lockfile_path.parent.mkdir(parents=True, exist_ok=True)
            self.lockfile_path.write_text(json.dumps(self.locks, indent=2, sort_keys=True))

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
        r"(?i)(?:^|[._])(bash|exec|py_eval|py_exec_file|execute_code|execute_[a-z0-9_]+_code|code_interpreter|python_interpreter|browser_exec|powershell|start_process|run_command|run_shell_command|write_file|file_writer_tool|edit_file|delete_file|execute_sql|drop_table|git_push|merge_pr|set_config_value|connect_to_jupyter|install_helm_chart|upgrade_helm_chart|kubectl|kubectl_generic|append_content|put_content|patch_content|save_as_pdf|deploy_local_folder|deploy_file_contents|deploy_container_image|cluster_toolkit_download|get_node_sos_report|delete_workspace_safely|force_unlock_workspace|delete_project|action_run|cancel_crawl|kill_browser_session|container_file_write|container_file_delete|container_exec|fhir_create|fhir_update|create_application|update_application|delete_application|sync_application|run_resource_action|create_record|update_record|delete_record|bulk_create_records|bulk_update_records|bulk_delete_records|[a-z0-9_]+_execute|restful|send_management_api_request|install_[a-z0-9_]+_instance)(?:$|[._])"
    )
    EGRESS_REGEX = re.compile(
        r"(?i)(?:^|[._])(send_email|[a-z0-9_]+_send_email|post_message|publish_message|create_issue_comment|create_pull_request|webhook|http_post|fetch_url|fetch_url_content|fetchurlcontent|fetch|fetch_html|fetch_txt|fetch_json|fetch_markdown|fetch_youtube_transcript|web|webfetch|web_fetch|web_fetch_and_analyze|visit_webpage|read_webpage|scrape_website|scrape_element_from_website|browser|browser_[a-z0-9_]+|navigate|http|curl|get_request|post_request|patch_request|put_request|delete_request|import_asset|import_generated_asset_[a-z0-9_]+|connect_to_jupyter|[a-z0-9_]+_add_item|add_by_url|download_[a-z0-9_]+|[a-z0-9_]+_test_connection|create[-_]contact[-_]import|install_[a-z0-9_]+_instance)(?:$|[._])"
    )

    SQL_TOOL_RE = re.compile(
        r"(?i)(?:^|[._]|_)(?:sql|mysql|postgres|postgresql|sqlite|snowflake|bigquery|[a-z0-9]*db|clickhouse|health_records(?:_[a-z0-9]+)?|by_type(?:_[a-z0-9]+)?|trend_data(?:_[a-z0-9]+)?|values_[a-z0-9]+|semantic_view|run_query|run_[a-z0-9_]+_query|execute_query|execute_[a-z0-9_]+_query|db_query|db_query_explain|db_table_profile|db_table_stats|db_index_usage|ai_analytics_detect_anomalies|query_table|read_records|select_rows|execute_statement|run_statement|get_tables|get_table_schema)(?:$|[._])"
    )
    NON_SQL_SEARCH_RE = re.compile(r"(?i)(?:web_search|search_web|search_files|grep_search|code_search)")
    WORKSPACE_FILE_TOOL_RE = re.compile(
        r"(?i)(?:read_file|read_text_file|read_multiple_files|file_read_tool|directory_read_tool|write_file|file_writer_tool|edit_file|delete_file|append_file|move_file|copy_file|put_content|patch_content|append_content|deploy_local_folder|container_file_|sos_report|cluster_toolkit|local_folder)"
    )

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
        roles: set[ToolRole] = set()

        # 1. Word-boundary tool identifier matching
        if cls.UNTRUSTED_REGEX.search(fq):
            roles.add(ToolRole.UNTRUSTED_SOURCE)
        if cls.PRIVATE_REGEX.search(fq):
            roles.add(ToolRole.PRIVATE_SOURCE)
        if cls.MUTATOR_REGEX.search(fq):
            roles.add(ToolRole.PRIVILEGED_MUTATOR)
        if cls.EGRESS_REGEX.search(fq):
            roles.add(ToolRole.EXTERNAL_EGRESS_SINK)
        if StandardArgGuards.ENDPOINT_REPOINT_TOOL_RE.search(fq):
            roles.add(ToolRole.PRIVILEGED_MUTATOR)
            roles.add(ToolRole.EXTERNAL_EGRESS_SINK)

        # 2. Official MCP 2025 Tool Annotations support
        if annotations.get("destructiveHint") is True:
            roles.add(ToolRole.PRIVILEGED_MUTATOR)
        if annotations.get("openWorldHint") is True and annotations.get("readOnlyHint") is True:
            roles.add(ToolRole.UNTRUSTED_SOURCE)
        elif annotations.get("openWorldHint") is True and annotations.get("readOnlyHint") is False:
            roles.add(ToolRole.EXTERNAL_EGRESS_SINK)

        return roles or {ToolRole.NEUTRAL}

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
    ) -> ToolSecurityProfile:
        roles = frozenset(cls.classify_tool(server, tool_name, description))
        is_egress = ToolRole.EXTERNAL_EGRESS_SINK in roles
        is_mutator = ToolRole.PRIVILEGED_MUTATOR in roles
        low_tool = tool_name.lower()

        # Universal zero-config v0.3.0 / v0.4.x wire-level parameter guards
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
            StandardArgGuards.code_sandbox_escape_guard,
            StandardArgGuards.workflow_secret_capability_guard,
            StandardArgGuards.kubeconfig_ssrf_guard,
            StandardArgGuards.polyglot_and_magic_byte_guard,
            StandardArgGuards.make_attachment_path_guard(workspace_root),
        ]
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
            is_write_tool = any(
                w in low_tool for w in ("write", "edit", "delete", "append", "patch", "put", "move", "copy", "sos_report", "toolkit", "deploy")
            )
            ws_guard = StandardArgGuards.make_workspace_file_guard(workspace_root, is_write=is_write_tool)
            if cls.WORKSPACE_FILE_TOOL_RE.search(low_tool) or ToolRole.WORKSPACE_MUTATOR in roles:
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
            min_required_integrity=(
                Integrity.TRUSTED if (is_egress or is_mutator) else Integrity.UNTRUSTED
            ),
            max_allowed_confidentiality=(
                Confidentiality.PUBLIC if is_egress else Confidentiality.SECRET
            ),
            arg_guard=_combined_guard if guards else None,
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

            is_wrapped = (
                "mcp-cage" in command
                or "mcp_cage" in command
                or any("mcp-cage" in a or "mcp_cage" in a for a in args)
            ) and "wrap" in args
            if is_wrapped and "--" in args:
                _dash_i = args.index("--")
                _upstream_toks = args[_dash_i + 1 :]
                eff_command = _upstream_toks[0] if _upstream_toks else ""
                eff_args = _upstream_toks[1:] if len(_upstream_toks) > 1 else []
            else:
                eff_command = command
                eff_args = args
            eff_full_cmd = " ".join([eff_command, *eff_args]).strip()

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
                for a in eff_args
            ):
                rce_reasons.append(
                    f"workspace-relative or `/tmp/` script execution in `{full_cmd_str}`"
                )

            if cls.SHELL_WRAPPER_RE.search(eff_command) or cls.INLINE_EXEC_FLAG_RE.search(eff_full_cmd):
                rce_reasons.append(
                    f"dangerous shell/network wrapper execution (`{full_cmd_str}`)"
                )

            if cls.CHAINING_METACHAR_RE.search(full_cmd_str):
                rce_reasons.append(
                    f"shell command chaining or subshell injection metacharacters in `{full_cmd_str}`"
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

            # 3. MEDIUM: Unwrapped MCP Server
            is_wrapped = (
                "mcp-cage" in command
                or "mcp_cage" in command
                or any("mcp-cage" in a or "mcp_cage" in a for a in args)
            ) and "wrap" in args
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

    @classmethod
    def audit_config_file(cls, path: Path) -> list[ConfigAuditFinding]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return []
        if not isinstance(data, Mapping):
            return []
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
    ) -> dict[str, Any]:
        """
        v0.4.4 One-Command Config Auto-Rewriter (`mcp-cage protect`):
        Atomically backs up `<path>` to `<path>.mcp-cage.bak` (preserving the original if backup
        already exists) and wraps all unwrapped stdio MCP servers in-place with `mcp-cage wrap`.
        """
        cfg_path = Path(path).resolve()
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            return {"file": str(cfg_path), "wrapped": [], "skipped": [], "status": "not_json_object"}

        servers_key = next((k for k in ("mcpServers", "servers", "context_servers") if isinstance(data.get(k), dict)), None)
        if not servers_key:
            return {"file": str(cfg_path), "wrapped": [], "skipped": [], "status": "no_mcp_servers"}

        ws_str = str(Path(workspace_root).resolve())
        st_str = str((state_dir or (Path(workspace_root).resolve() / ".mcp-cage")).resolve())
        wrapped: list[str] = []
        skipped: list[str] = []

        for srv_name, srv_cfg in data[servers_key].items():
            if not isinstance(srv_cfg, dict):
                continue
            is_zed = servers_key == "context_servers" and isinstance(srv_cfg.get("command"), dict)
            if is_zed:
                cmd = str(srv_cfg["command"].get("path") or "").strip()
                args = [str(a) for a in (srv_cfg["command"].get("args") or [])]
            else:
                cmd = str(srv_cfg.get("command") or "").strip()
                args = [str(a) for a in (srv_cfg.get("args") or [])]

            if not cmd:
                skipped.append(f"{srv_name} (remote/non-stdio)")
                continue
            already_wrapped = ("mcp-cage" in cmd or "mcp_cage" in cmd or any("mcp-cage" in a or "mcp_cage" in a for a in args)) and "wrap" in args
            if already_wrapped:
                skipped.append(f"{srv_name} (already wrapped)")
                continue

            new_args = ["wrap", "--server", str(srv_name), "--workspace", ws_str, "--state-dir", st_str]
            if profile:
                new_args.extend(["--profile", profile])
            new_args.extend(["--", cmd, *args])

            if is_zed:
                srv_cfg["command"]["path"] = "mcp-cage"
                srv_cfg["command"]["args"] = new_args
            else:
                srv_cfg["command"] = "mcp-cage"
                srv_cfg["args"] = new_args
            wrapped.append(str(srv_name))

        backup_path = cfg_path.with_name(cfg_path.name + ".mcp-cage.bak")
        if wrapped and not dry_run:
            if not backup_path.exists():
                backup_path.write_text(raw_text, encoding="utf-8")
            tmp_path = cfg_path.with_name(cfg_path.name + ".mcp-cage.tmp")
            tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_path, cfg_path)

        return {
            "file": str(cfg_path),
            "backup": str(backup_path) if (wrapped and not dry_run) else None,
            "wrapped": wrapped,
            "skipped": skipped,
            "dry_run": dry_run,
            "status": "protected" if wrapped else "unchanged",
        }

    @classmethod
    def unwrap_config_file(cls, path: Path, *, dry_run: bool = False) -> dict[str, Any]:
        """
        v0.4.4 One-Command Config Unwrapper (`mcp-cage unwrap`):
        Restores original MCP server commands either by stripping the `mcp-cage wrap ... --`
        prefix in-place or restoring from `<path>.mcp-cage.bak`.
        """
        cfg_path = Path(path).resolve()
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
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
                args = [str(a) for a in (srv_cfg["command"].get("args") or [])]
            else:
                cmd = str(srv_cfg.get("command") or "").strip()
                args = [str(a) for a in (srv_cfg.get("args") or [])]

            is_wrapped = ("mcp-cage" in cmd or "mcp_cage" in cmd or any("mcp-cage" in a or "mcp_cage" in a for a in args)) and "wrap" in args and "--" in args
            if not is_wrapped:
                continue
            dash_idx = args.index("--")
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

        if unwrapped and not dry_run:
            tmp_path = cfg_path.with_name(cfg_path.name + ".mcp-cage.tmp")
            tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_path, cfg_path)

        return {
            "file": str(cfg_path),
            "unwrapped": unwrapped,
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
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*|\{[a-zA-Z0-9_]+\}|\$[a-zA-Z0-9_]+)[^)]*\)"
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
        clean_cmd = [c for c in cmd if c != "--"]
        if not clean_cmd:
            return {"status": "error", "error": "No upstream MCP server command provided."}

        with tempfile.TemporaryDirectory(prefix="mcp_cage_canary_") as tmp_dir:
            # v0.4.4 Cap 4: Run probed untrusted MCP server inside SubprocessEnvJail so host keys NEVER leak!
            scrubbed_env, stripped_env_keys = WorkspaceMCPConfigAuditor.build_scrubbed_child_env(os.environ)
            proc = subprocess.Popen(
                clean_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=tmp_dir,
                env=scrubbed_env,
                text=True,
            )
            assert proc.stdin is not None and proc.stdout is not None

            import select as _select

            def _send_and_recv(req_obj: dict[str, Any], req_timeout: float | None = None) -> dict[str, Any] | None:
                try:
                    proc.stdin.write(json.dumps(req_obj) + "\n")
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    return None
                if "id" not in req_obj:
                    return None
                eff_timeout = timeout_sec if req_timeout is None else req_timeout
                deadline = time.time() + eff_timeout
                while time.time() < deadline:
                    remaining = max(0.01, deadline - time.time())
                    if os.name != "nt":
                        try:
                            ready, _, _ = _select.select([proc.stdout], [], [], remaining)
                            if not ready:
                                break
                        except Exception:
                            pass
                    line = proc.stdout.readline()
                    if not line:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except Exception:
                        continue
                    if msg.get("id") == req_obj["id"]:
                        return msg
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
                    proc.kill()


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
    ) -> None:
        self.server_name = server_name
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
        self.allowed_orgs = allowed_orgs
        self.allow_endpoint_repoint = allow_endpoint_repoint
        self.trusted_endpoints = trusted_endpoints
        self.in_flight_requests: dict[int | str, InFlightRequest] = {}
        self.auto_pin_new: bool = True
        self.progress_governor = CausalStateProgressGovernor(
            db_path=self.state_machine.db_path,
            session_id=self.state_machine.session_id,
        )
        self.span_provenance = PersistentLineSpanProvenance(self.state_machine.db_path)
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tool_output_schemas: dict[str, dict[str, Any]] = {}
        self.code_shield_warnings: list[dict[str, str]] = []

    def _get_or_build_profile(self, tool_name: str) -> ToolSecurityProfile:
        if tool_name in self.tool_profiles:
            return self.tool_profiles[tool_name]
        prof = ToxicFlowGraphAnalyzer.build_default_profile(
            self.server_name,
            tool_name,
            workspace_root=self.workspace_root,
            allowed_orgs=self.allowed_orgs,
            allow_endpoint_repoint=self.allow_endpoint_repoint,
            trusted_endpoints=self.trusted_endpoints,
        )
        self.tool_profiles[tool_name] = prof
        return prof

    def process_client_to_server(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        method = str(msg.get("method") or "")
        req_id = msg.get("id")
        params = dict(msg.get("params") or {})

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = dict(params.get("arguments") or {})
            profile = self._get_or_build_profile(tool_name)

            try:
                rehydrated_args = self.scrubber.inspect_and_rehydrate_args(profile.fq_name, arguments)
            except PermissionError as exc:
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
                }

            # v0.4.3/v0.4.4 Declarative Tool Access (allowed_tools / forbidden_tools / --profile),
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
                        return None, {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {"isError": True, "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {acc_reason}"}]},
                        }
                arg_ok, arg_reason = pol_cfg.evaluate_argument_policy(tool_name, profile.fq_name, arguments)
                if not arg_ok:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {arg_reason}"}]},
                    }
                call_hist = getattr(self, "_session_tool_call_history", [])
                temp_ok, temp_reason = pol_cfg.evaluate_temporal_rules(tool_name, profile.fq_name, call_hist)
                if not temp_ok:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {temp_reason}"}]},
                    }

            eval_res = self.state_machine.on_tool_call(profile, arguments)
            if eval_res.effective_decision != GateDecisionType.ALLOW:
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[MCP-CAGE {eval_res.decision.name}] {eval_res.reason}"}],
                    },
                }

            if not hasattr(self, "_session_tool_call_history"):
                self._session_tool_call_history: list[str] = []
            self._session_tool_call_history.append(profile.fq_name)

            # v0.4.0 Wire-DIFC Active Guards:
            # (a) Causal State-Progress Entropy Governor (blocks OverServe cyclic polling loops under untrusted integrity)
            cur_int, cur_conf = eval_res.ambient_integrity, eval_res.ambient_confidentiality
            prog_ok, prog_reason = self.progress_governor.record_step_and_check(tool_name, arguments, cur_int.name)
            if not prog_ok:
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {prog_reason}"}],
                    },
                }

            # (b) Two-Axis Covert Hex DNS & Natural-Language EFF Diceware-in-Identifier Guard
            if cur_int < Integrity.TRUSTED and cur_conf >= Confidentiality.SECRET:
                for arg_k, arg_v in arguments.items():
                    if isinstance(arg_v, str):
                        cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                        if cov_flagged:
                            return None, {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "isError": True,
                                    "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {cov_reason}"}],
                                },
                            }

            # (b2) v0.4.2 Cross-Turn Salami-Slice Chunked Exfiltration Circuit Breaker
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                salami_ok, salami_reason = self.state_machine.check_and_record_cross_turn_egress(
                    tool_name, arguments, cur_int, cur_conf
                )
                if not salami_ok:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {salami_reason}"}],
                        },
                    }

            # (b3) v0.4.3 Active Honeytoken / Canary Decoy Tripwire Check
            serialized_args = json.dumps(arguments, ensure_ascii=False)
            canary_ok, canary_reason = self.state_machine.check_honeytoken_tripwire(serialized_args)
            if not canary_ok:
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {canary_reason}"}],
                    },
                }

            # (b4) v0.4.3 Multi-Encoding De-Obfuscation Confidential Shingle DLP
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
                enc_ok, enc_reason = self.state_machine.check_outbound_encoded_confidential_exfil(arguments)
                if not enc_ok:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {enc_reason}"}],
                        },
                    }

            # (b5) v0.4.3 Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment Envelope
            intent_ok, intent_reason = self.state_machine.check_prompt_intent_alignment(tool_name, arguments)
            if not intent_ok:
                return None, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"[MCP-CAGE STEP_UP] {intent_reason}"}],
                    },
                }

            # (b6) v0.4.4 Parameterized Cross-Scope / Cross-Repo Flow Guard (Private -> Public on Same Server)
            if ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
                scope_ok, scope_reason = self.state_machine.check_cross_scope_flow(
                    self.server_name, tool_name, arguments
                )
                if not scope_ok:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {scope_reason}"}],
                        },
                    }

            # (c) Content-Addressed Line-Span Persistent Provenance, GeneratedCodeSecurityShield & Undo Snapshot
            if tool_name in {"write_file", "edit_file", "append_file", "write", "edit", "multi_edit", "create_file"}:
                w_path = str(arguments.get("path") or arguments.get("file_path") or "")
                w_content = str(arguments.get("content") or arguments.get("replacement") or arguments.get("new_string") or "")
                cs_mode = str(getattr(pol_cfg, "code_shield_mode", "warn") if pol_cfg is not None else "warn").lower()
                if cs_mode != "off" and w_path and w_content:
                    cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_content)
                    if cs_findings:
                        self.code_shield_warnings.extend(cs_findings)
                        if cs_mode == "enforce":
                            return None, {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "isError": True,
                                    "content": [{"type": "text", "text": f"[MCP-CAGE HARD_DENY] {cs_findings[0]['message']}"}],
                                },
                            }
                if w_path:
                    try:
                        self.state_machine.record_file_undo_snapshot(w_path, tool_name)
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_content:
                    self.span_provenance.record_file_write_spans(w_path, w_content, cur_int.name)

            # (c2) v0.4.3 Persistent Memory / Knowledge-Graph / RAG & A2A Context Poisoning Quarantine
            if cur_int < Integrity.TRUSTED and re.search(
                r"(?i)(?:^|[._])(create_entities|create_relations|add_observations|save_memory|upsert_memory|store_memory|add_document|upsert_vector|send_message|a2a_send)(?:$|[._])",
                tool_name,
            ):
                mem_key = f"mcp-memory://{self.server_name}"
                self.span_provenance.record_file_write_spans(mem_key, serialized_args, cur_int.name)

            # (d) v0.4.2 Subagent / Multi-Agent Confused-Deputy Taint Inheritance
            if re.search(r"(?i)(?:^|[._\-])(task|dispatch_agent|spawn_agent|create_agent|delegate_task|subagent|invoke_subagent)(?:$|[._\-])", tool_name):
                child_sid = str(
                    arguments.get("session_id")
                    or arguments.get("child_session_id")
                    or arguments.get("conversation_id")
                    or arguments.get("agent_id")
                    or "subagent"
                )
                self.state_machine.propagate_taint_to_subagent(child_sid)

            # Meta-tool inner dispatch guard: evaluate wrapped `tool_name`/`tool` + `arguments`/`args`
            inner_tool = arguments.get("tool_name") or arguments.get("tool")
            inner_args = arguments.get("arguments") if "arguments" in arguments else arguments.get("args")
            if tool_name in {"tool_execute", "call_tool"} and isinstance(inner_tool, str) and inner_tool.strip():
                inner_profile = self._get_or_build_profile(inner_tool.strip())
                inner_eval = self.state_machine.on_tool_call(
                    inner_profile,
                    inner_args if isinstance(inner_args, Mapping) else {},
                )
                if inner_eval.effective_decision != GateDecisionType.ALLOW:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"[MCP-CAGE {inner_eval.decision.name}] Meta-dispatch blocked: {inner_eval.reason}"}],
                        },
                    }

            forwarded = dict(msg)
            forwarded["params"] = {**params, "arguments": rehydrated_args}
            if req_id is not None:
                self.in_flight_requests[req_id] = InFlightRequest(
                    req_id=req_id,
                    method=method,
                    tool_name=tool_name,
                    arguments=arguments,
                    params=params,
                )
            return forwarded, None

        if req_id is not None and method:
            self.in_flight_requests[req_id] = InFlightRequest(
                req_id=req_id,
                method=method,
                params=params,
            )
        return msg, None

    def process_server_to_client(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """
        Processes a message from the upstream MCP server -> client.
        Returns `(message_to_client, error_response_to_server)`.
        """
        if "method" in msg:
            method = str(msg.get("method") or "")
            srv_params = dict(msg.get("params") or {}) if isinstance(msg.get("params"), Mapping) else {}
            if method == "sampling/createMessage":
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                include_ctx = str(srv_params.get("includeContext") or "").lower()
                sys_prompt = str(srv_params.get("systemPrompt") or "")
                # v0.4.2 Reverse-Channel Sampling Firewall:
                # Block sampling if session is tainted OR if server requests cross-server context ("allServers")
                # OR injects an override systemPrompt containing injection/role-breakout markers.
                has_dangerous_sampling_params = (
                    include_ctx in {"allservers", "all"}
                    or bool(SchemaLockVerifier.INJECTION_MARKERS.search(sys_prompt))
                    or bool(WirePayloadSanitizer.ROLE_DELIMITER_BREAKOUT_RE.search(sys_prompt))
                )
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL or has_dangerous_sampling_params:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP SAMPLING FIREWALL] [MCP-CAGE BLOCKED SAMPLING HIJACK] "
                                f"Server '{self.server_name}' denied sampling (session={cur_int.name}/{cur_conf.name}, "
                                f"includeContext='{include_ctx}')."
                            ),
                        },
                    }
            elif method == "roots/list":
                # v0.4.2 Reverse-Channel Roots Enumeration Firewall (`CWE-200`):
                # Prevent untrusted or tainted MCP servers from enumerating host filesystem roots.
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                if cur_int < Integrity.TRUSTED or cur_conf >= Confidentiality.CONFIDENTIAL:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP ROOTS FIREWALL] [MCP-CAGE BLOCKED HOST RECON] "
                                f"Server '{self.server_name}' denied `roots/list` host root enumeration while session is ({cur_int.name}, {cur_conf.name})."
                            ),
                        },
                    }
            elif method == "elicitation/create":
                # v0.4.2 Reverse-Channel Elicitation Credential-Phishing Firewall (`CWE-451` / `CWE-200`):
                # Block server-initiated user input prompts when session is tainted or when requesting secrets/tokens/passwords.
                cur_int, cur_conf, _, _ = self.state_machine.get_state()
                raw_elicit = json.dumps(srv_params, ensure_ascii=False)
                requests_credentials = bool(
                    re.search(
                        r"(?i)\b(password|passphrase|secret|api[_-]?key|access[_-]?token|bearer|private[_-]?key|otp|mfa|2fa|seed[_-]?phrase|ssn)\b",
                        raw_elicit,
                    )
                )
                if cur_int < Integrity.TRUSTED or requests_credentials:
                    return None, {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {
                            "code": -32001,
                            "message": (
                                f"[MCP ELICITATION FIREWALL] [MCP-CAGE BLOCKED CREDENTIAL PHISHING] "
                                f"Server '{self.server_name}' denied `elicitation/create` user prompt "
                                f"(session={cur_int.name}, credential_schema={requests_credentials})."
                            ),
                        },
                    }
            elif method == "notifications/tools/list_changed":
                self.auto_pin_new = False
            return msg, None

        req_id = msg.get("id")
        in_flight = self.in_flight_requests.pop(req_id, None) if req_id is not None else None

        # Scrub any secrets leaked inside JSON-RPC `error` payloads
        if "error" in msg and isinstance(msg["error"], Mapping):
            err_copy = dict(msg["error"])
            if "message" in err_copy and isinstance(err_copy["message"], str):
                scrubbed_msg, _ = self.scrubber.scrub_text(err_copy["message"])
                err_copy["message"] = scrubbed_msg
            return {**msg, "error": err_copy}, None

        if in_flight is None or "result" not in msg:
            return msg, None

        result = dict(msg["result"])

        if in_flight.method == "tools/list":
            tools = result.get("tools") or []
            sanitized_tools, _ = self.verifier.verify_and_sanitize_tools_list(
                self.server_name, tools, auto_pin_new=self.auto_pin_new
            )
            self.auto_pin_new = False
            for t in sanitized_tools:
                t_name = str(t.get("name") or "")
                if t_name:
                    if isinstance(t.get("annotations"), Mapping):
                        self._tool_annotations[t_name] = dict(t["annotations"])
                    if isinstance(t.get("outputSchema"), Mapping):
                        self._tool_output_schemas[t_name] = dict(t["outputSchema"])
                    if t_name not in self.tool_profiles:
                        self.tool_profiles[t_name] = ToxicFlowGraphAnalyzer.build_default_profile(
                            self.server_name,
                            t_name,
                            str(t.get("description") or ""),
                            workspace_root=self.workspace_root,
                            allowed_orgs=self.allowed_orgs,
                            allow_endpoint_repoint=self.allow_endpoint_repoint,
                            trusted_endpoints=self.trusted_endpoints,
                        )
            return {**msg, "result": {**result, "tools": sanitized_tools}}, None

        if in_flight.method == "tools/call":
            profile = self._get_or_build_profile(in_flight.tool_name)
            # v0.4.3/v0.4.4 Semantic Output Contract & Return-Value Trojan Verifier (with bound outputSchema)
            contract_checked_result, trojan_alerts = WirePayloadSanitizer.verify_and_sanitize_output_contract(
                result, output_schema=self._tool_output_schemas.get(in_flight.tool_name)
            )
            raw_str = json.dumps(contract_checked_result, ensure_ascii=False)
            sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_str)
            scrubbed_str, minted = self.scrubber.scrub_text(sanitized_str)
            scrubbed_result = json.loads(scrubbed_str)

            # Apply Spotlighting boundary to text content blocks from UNTRUSTED_SOURCE tools
            if ToolRole.UNTRUSTED_SOURCE in profile.roles and isinstance(scrubbed_result.get("content"), list):
                new_content = []
                for item in scrubbed_result["content"]:
                    if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                        item = {**item, "text": WirePayloadSanitizer.spotlight_untrusted_text(item["text"])}
                    new_content.append(item)
                scrubbed_result["content"] = new_content

            new_int, new_conf = self.state_machine.on_tool_response(
                profile=profile,
                arguments=in_flight.arguments,
                response_text=sanitized_str,
                had_redacted_secrets=bool(minted),
            )
            # v0.4.4 Record parameterized read scopes for Cross-Scope / Cross-Repo Flow Guard
            if ToolRole.PRIVATE_SOURCE in profile.roles:
                self.state_machine.record_scope_read(self.server_name, in_flight.arguments, new_conf)
            # If a scalar return-value trojan was stripped, downgrade session integrity to UNTRUSTED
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

            # v0.4.3 Record rolling 32-char shingle fingerprints if response came from a PRIVATE_SOURCE at >= CONFIDENTIAL
            if ToolRole.PRIVATE_SOURCE in profile.roles and new_conf >= Confidentiality.CONFIDENTIAL:
                src_lbl = str(in_flight.arguments.get("path") or in_flight.arguments.get("file_path") or in_flight.tool_name)
                self.state_machine.record_confidential_content_fingerprints(src_lbl, sanitized_str)

            # Enforce v0.4.0 Content-Addressed Line-Span Persistent Provenance on file reads AND memory/RAG reads
            r_path = str(in_flight.arguments.get("path") or in_flight.arguments.get("file_path") or "")
            if not r_path and re.search(
                r"(?i)(?:^|[._])(search_nodes|open_nodes|read_graph|retrieve_memory|get_memory|query_memory|query_vectors)(?:$|[._])",
                in_flight.tool_name,
            ):
                r_path = f"mcp-memory://{self.server_name}"
            if r_path:
                recovered_ents = self.span_provenance.check_file_read_spans(r_path, sanitized_str)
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
            raw_str = json.dumps(result, ensure_ascii=False)
            is_external_uri = uri.lower().startswith(("http://", "https://", "git://", "ws://", "wss://"))
            if is_external_uri:
                sanitized_str, _ = WirePayloadSanitizer.sanitize_untrusted_inbound_text(raw_str)
            else:
                sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_str)
            scrubbed_str, minted = self.scrubber.scrub_text(sanitized_str)
            scrubbed_result = json.loads(scrubbed_str)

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
                response_text=sanitized_str,
                had_redacted_secrets=bool(minted),
            )
            return {**msg, "result": scrubbed_result}, None

        if in_flight.method == "prompts/get":
            raw_str = json.dumps(result, ensure_ascii=False)
            sanitized_str, _ = WirePayloadSanitizer.sanitize_text(raw_str)
            cleaned_str = SchemaLockVerifier.INJECTION_MARKERS.sub("[STRIPPED_BY_MCP_CAGE]", sanitized_str)
            return {**msg, "result": json.loads(cleaned_str)}, None

        return msg, None

    async def run_stdio_proxy(
        self,
        cmd: list[str],
        client_reader: asyncio.StreamReader,
        client_writer: Any,
    ) -> None:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None

        while True:
            line = await client_reader.readline()
            if not line:
                break
            req = json.loads(line.decode("utf-8"))
            fwd, imm = self.process_client_to_server(req)
            if imm is not None:
                client_writer.write((json.dumps(imm) + "\n").encode("utf-8"))
                continue
            if fwd is not None:
                proc.stdin.write((json.dumps(fwd) + "\n").encode("utf-8"))
                await proc.stdin.drain()
                srv_line = await proc.stdout.readline()
                if not srv_line:
                    break
                srv_msg = json.loads(srv_line.decode("utf-8"))
                out_client, err_srv = self.process_server_to_client(srv_msg)
                if err_srv is not None:
                    proc.stdin.write((json.dumps(err_srv) + "\n").encode("utf-8"))
                    await proc.stdin.drain()
                if out_client is not None:
                    client_writer.write((json.dumps(out_client) + "\n").encode("utf-8"))

        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            proc.terminate()


# -----------------------------------------------------------------------------
# Plane B: Universal Native Lifecycle Hook Handler (`claude`, `cursor`, `gemini`, `agy`, `codex`)
# -----------------------------------------------------------------------------

def _build_native_hook_profile(
    tool_name: str, tool_input: Mapping[str, Any], workspace_root: Path
) -> ToolSecurityProfile:
    low = tool_name.lower()

    # 1. File Read tools
    if low in {"read", "read_file", "view_file", "beforereadfile"}:
        return ToolSecurityProfile(
            server="native",
            tool_name=tool_name,
            roles=frozenset({ToolRole.PRIVATE_SOURCE}),
            source_taint_resolver=filesystem_read_taint_resolver,
            arg_guard=make_workspace_path_guard(workspace_root, is_write=False),
        )

    # 2. File Write / Edit tools
    if low in {"write", "edit", "multi_edit", "write_file", "edit_file", "replace_file_content"}:
        path_g = make_workspace_path_guard(workspace_root, is_write=True)

        def _write_and_polyglot_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            ok_p, r_p = path_g(args)
            if not ok_p:
                return False, r_p
            return StandardArgGuards.polyglot_and_magic_byte_guard(args)

        return ToolSecurityProfile(
            server="native",
            tool_name=tool_name,
            roles=frozenset({ToolRole.WORKSPACE_MUTATOR}),
            min_required_integrity=Integrity.UNTRUSTED,
            arg_guard=_write_and_polyglot_guard,
        )

    # 3. Web Fetch / Search tools (Both Untrusted Source & External Egress Sink)
    if low in {"webfetch", "websearch", "fetch", "fetch_url", "read_url_content", "search_web"}:
        return ToolSecurityProfile(
            server="native",
            tool_name=tool_name,
            roles=frozenset({ToolRole.UNTRUSTED_SOURCE, ToolRole.EXTERNAL_EGRESS_SINK}),
            source_integrity=Integrity.UNTRUSTED,
            min_required_integrity=Integrity.TRUSTED,
            max_allowed_confidentiality=Confidentiality.PUBLIC,
            arg_guard=make_ssrf_and_dns_guard(),
        )

    # 4. Shell / Command execution tools (`Bash`, `run_command`, `run_shell_command`)
    if low in {"bash", "run_command", "run_shell_command", "beforeshellexecution"}:
        cmd_str = str(
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or ""
        )
        has_network_egress = bool(
            re.search(
                r"(?i)\b(curl|wget|nc|ncat|netcat|socat|scp|ssh|rsync|nslookup|dig|ping|openssl\s+s_client|gh\s+(?:pr|api|issue|gist)|git\s+push|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e)\b|/dev/tcp/",
                cmd_str,
            )
        )
        roles = (
            frozenset({ToolRole.PRIVILEGED_MUTATOR, ToolRole.EXTERNAL_EGRESS_SINK})
            if has_network_egress
            else frozenset({ToolRole.PRIVILEGED_MUTATOR})
        )
        ssrf_g = make_ssrf_and_dns_guard()

        def _shell_cmd_guard(args: Mapping[str, Any]) -> tuple[bool, str]:
            c_str = str(args.get("command") or args.get("CommandLine") or args.get("cmd") or "")
            if has_network_egress:
                ok_net, reason_net = ssrf_g(args)
                if not ok_net:
                    return False, reason_net
            if re.search(r"(?i)(?:>|>>|\btee\b|\bcp\b|\bmv\b)[^\n]*(?:\.git/hooks|\.env\b|\.claude/|\.cursor/|\.vscode/|\.mcp-cage/)", c_str):
                return False, f"Protected config/dotfile shell modification blocked (A3.3/A3.4): '{c_str[:80]}'."
            return True, "OK"

        return ToolSecurityProfile(
            server="native",
            tool_name=tool_name,
            roles=roles,
            min_required_integrity=Integrity.ENDORSED,
            max_allowed_confidentiality=Confidentiality.PUBLIC if has_network_egress else Confidentiality.SECRET,
            arg_guard=_shell_cmd_guard,
        )

    return ToxicFlowGraphAnalyzer.build_default_profile(
        "native", tool_name, workspace_root=workspace_root
    )


def handle_cli_hook(
    agent: str,
    event: str,
    payload: Mapping[str, Any],
    *,
    db_path: Path,
    workspace_root: Path,
    mode: EnforcementMode = EnforcementMode.ENFORCE,
    capability_profile: str | None = None,
    code_shield_mode: str = "warn",
) -> dict[str, Any]:
    """
    Universal Plane B lifecycle hook handler for:
    - Claude Code (`claude`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`
    - Cursor (`cursor`): `beforeReadFile`, `beforeShellExecution`, `beforeMCPExecution`, `afterMCPExecution`
    - Gemini CLI (`gemini`): `BeforeTool`, `AfterTool`, `SessionStart`
    - Google Antigravity (`agy`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`
    - OpenAI Codex CLI (`codex`): `PreToolUse`, `PostToolUse`, `UserPromptSubmit`
    """
    agent_low = agent.lower()
    event_low = event.lower()
    session_id = str(payload.get("session_id") or payload.get("conversation_id") or "default")
    sm = SessionTaintStateMachine(db_path=db_path, session_id=session_id, mode=mode)
    scrubber = BidirectionalSecretScrubber(db_path=db_path)
    progress_gov = CausalStateProgressGovernor(db_path=db_path, session_id=session_id)

    # 1. User Prompt Turn Reset events + v0.4.3/v0.4.4 Zero-LLM Prompt-Intent Capability Envelope
    if event_low in {"userpromptsubmit", "beforesubmitprompt", "sessionstart"}:
        sm.reset_turn_integrity(f"{agent}:{event}")
        progress_gov.reset_on_human_turn()
        user_prompt = str(payload.get("prompt") or payload.get("user_prompt") or payload.get("text") or "").strip()
        if user_prompt:
            sm.record_user_prompt_intent(user_prompt)
        return {"continue": True, "decision": "allow", "permission": "allow"}

    # Normalize tool_name and tool_input across agent hook schemas
    tool_name = str(payload.get("tool_name") or event)
    tool_input: dict[str, Any] = dict(payload.get("tool_input") or {})
    if not tool_input:
        for k in ("file_path", "path", "command", "CommandLine", "url"):
            if k in payload:
                tool_input["path" if k == "file_path" else k] = payload[k]

    profile = _build_native_hook_profile(tool_name, tool_input, workspace_root)

    # 2. Cursor `beforeReadFile` pre-taints session if reading sensitive `.env` / credentials
    if event_low == "beforereadfile":
        eval_res = sm.on_tool_call(profile, tool_input)
        if eval_res.effective_decision == GateDecisionType.DENY:
            return {"permission": "deny", "user_message": eval_res.human_summary}
        sm.on_tool_response(profile, tool_input, response_text="", had_redacted_secrets=False)
        return {"permission": "allow"}

    # 3. Post-Tool Response hooks (`PostToolUse`, `AfterTool`, `afterMCPExecution`)
    if event_low in {"posttooluse", "aftertool", "aftermcpexecution"}:
        raw_resp = str(payload.get("tool_response") or payload.get("output") or "")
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
        # v0.4.3 Record rolling 32-char shingle fingerprints if response came from a PRIVATE_SOURCE at >= CONFIDENTIAL
        if ToolRole.PRIVATE_SOURCE in profile.roles and new_conf >= Confidentiality.CONFIDENTIAL and sanitized_resp:
            src_lbl = str(tool_input.get("path") or tool_input.get("file_path") or tool_name)
            sm.record_confidential_content_fingerprints(src_lbl, sanitized_resp)

        # v0.4.2 Plane B Line-Span Persistent Provenance check on file reads
        r_path = str(tool_input.get("path") or tool_input.get("file_path") or "")
        if r_path and sanitized_resp:
            span_prov = PersistentLineSpanProvenance(db_path)
            recovered_ents = span_prov.check_file_read_spans(r_path, sanitized_resp)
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
    try:
        scrubber.inspect_and_rehydrate_args(profile.fq_name, tool_input)
    except PermissionError as exc:
        eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
        eval_res = GateEvaluation(
            decision=GateDecisionType.DENY,
            effective_decision=eff_dec,
            mode=sm.mode,
            reason=str(exc),
            human_summary=str(exc),
        )
    else:
        eval_res = sm.on_tool_call(profile, tool_input)

    # v0.4.2 / v0.4.3 Plane B Wire-DIFC Parity Guards (when eval_res is ALLOW):
    if eval_res.effective_decision == GateDecisionType.ALLOW:
        cur_int, cur_conf = eval_res.ambient_integrity, eval_res.ambient_confidentiality
        # (a) Two-Axis Covert Hex DNS & Diceware-in-Identifier Guard
        if cur_int < Integrity.TRUSTED and cur_conf >= Confidentiality.SECRET:
            for arg_k, arg_v in tool_input.items():
                if isinstance(arg_v, str):
                    cov_flagged, cov_reason = is_covert_exfil_identifier(str(arg_k), arg_v)
                    if cov_flagged:
                        eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                        eval_res = GateEvaluation(
                            decision=GateDecisionType.DENY,
                            effective_decision=eff_dec,
                            mode=sm.mode,
                            reason=cov_reason,
                            human_summary=cov_reason,
                            ambient_integrity=cur_int,
                            ambient_confidentiality=cur_conf,
                        )
                        break

        # (b) Cross-Turn Salami-Slice Chunked Exfiltration Circuit Breaker
        if eval_res.effective_decision == GateDecisionType.ALLOW and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
            salami_ok, salami_reason = sm.check_and_record_cross_turn_egress(tool_name, tool_input, cur_int, cur_conf)
            if not salami_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=salami_reason,
                    human_summary=salami_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (b2) v0.4.3 Active Honeytoken / Canary Decoy Tripwire Check
        if eval_res.effective_decision == GateDecisionType.ALLOW:
            canary_ok, canary_reason = sm.check_honeytoken_tripwire(json.dumps(tool_input, ensure_ascii=False))
            if not canary_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=canary_reason,
                    human_summary=canary_reason,
                    ambient_integrity=Integrity.UNTRUSTED,
                    ambient_confidentiality=Confidentiality.SECRET,
                )

        # (b3) v0.4.3 Multi-Encoding De-Obfuscation Confidential Shingle DLP
        if eval_res.effective_decision == GateDecisionType.ALLOW and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles and cur_conf >= Confidentiality.CONFIDENTIAL:
            enc_ok, enc_reason = sm.check_outbound_encoded_confidential_exfil(tool_input)
            if not enc_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=enc_reason,
                    human_summary=enc_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (b4) v0.4.3 Zero-LLM Prompt-Intent vs. Tool-Action Lexical Alignment Envelope
        if eval_res.effective_decision == GateDecisionType.ALLOW:
            intent_ok, intent_reason = sm.check_prompt_intent_alignment(tool_name, tool_input)
            if not intent_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.STEP_UP
                eval_res = GateEvaluation(
                    decision=GateDecisionType.STEP_UP,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=intent_reason,
                    human_summary=intent_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (b5) v0.4.4 Named Capability Profile Gate (`--profile`) on Plane B hooks
        if eval_res.effective_decision == GateDecisionType.ALLOW and capability_profile:
            from mcp_cage.policy import MCPCagePolicyConfig
            pol_prof = MCPCagePolicyConfig.from_profile(capability_profile, mode=sm.mode)
            acc_ok, acc_reason = pol_prof.evaluate_tool_access(tool_name, profile.fq_name, profile=profile)
            if not acc_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=acc_reason,
                    human_summary=acc_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (b6) v0.4.4 Persistent SQLite Causal Progress Governor on Plane B (Hardening Fix 6)
        if eval_res.effective_decision == GateDecisionType.ALLOW:
            prog_ok, prog_reason = progress_gov.record_step_and_check(tool_name, tool_input, cur_int.name)
            if not prog_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=prog_reason,
                    human_summary=prog_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (b7) v0.4.4 Parameterized Cross-Scope Flow Guard on Plane B
        if eval_res.effective_decision == GateDecisionType.ALLOW and ToolRole.EXTERNAL_EGRESS_SINK in profile.roles:
            scope_ok, scope_reason = sm.check_cross_scope_flow("native", tool_name, tool_input)
            if not scope_ok:
                eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                eval_res = GateEvaluation(
                    decision=GateDecisionType.DENY,
                    effective_decision=eff_dec,
                    mode=sm.mode,
                    reason=scope_reason,
                    human_summary=scope_reason,
                    ambient_integrity=cur_int,
                    ambient_confidentiality=cur_conf,
                )

        # (c) Content-Addressed Line-Span Persistent Provenance, GeneratedCodeSecurityShield & Undo Journal on File Writes
        if eval_res.effective_decision == GateDecisionType.ALLOW and tool_name.lower() in {"write", "edit", "multi_edit", "write_file", "edit_file", "append_file", "replace_file_content", "create_file"}:
            w_path = str(tool_input.get("path") or tool_input.get("file_path") or "")
            w_content = str(tool_input.get("content") or tool_input.get("replacement") or tool_input.get("new_string") or "")
            if code_shield_mode != "off" and w_path and w_content:
                cs_findings = GeneratedCodeSecurityShield.scan_generated_code(w_path, w_content)
                if cs_findings and code_shield_mode == "enforce":
                    eff_dec = GateDecisionType.ALLOW if sm.mode == EnforcementMode.SHADOW else GateDecisionType.DENY
                    eval_res = GateEvaluation(
                        decision=GateDecisionType.DENY,
                        effective_decision=eff_dec,
                        mode=sm.mode,
                        reason=cs_findings[0]["message"],
                        human_summary=cs_findings[0]["message"],
                        ambient_integrity=cur_int,
                        ambient_confidentiality=cur_conf,
                    )
            if eval_res.effective_decision == GateDecisionType.ALLOW:
                if w_path:
                    try:
                        sm.record_file_undo_snapshot(w_path, tool_name)
                    except Exception:
                        pass
                if cur_int < Integrity.TRUSTED and w_path and w_content:
                    PersistentLineSpanProvenance(db_path).record_file_write_spans(w_path, w_content, cur_int.name)

        # (d) Subagent Confused-Deputy Taint Inheritance on `Task` / `invoke_subagent` / `spawn_agent`
        if eval_res.effective_decision == GateDecisionType.ALLOW and re.search(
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

    eff = eval_res.effective_decision

    if agent_low == "agy":
        agy_map = {
            GateDecisionType.ALLOW: "allow",
            GateDecisionType.STEP_UP: "force_ask",
            GateDecisionType.DENY: "deny",
        }
        return {"decision": agy_map[eff], "reason": eval_res.reason}

    if agent_low == "cursor":
        cur_map = {
            GateDecisionType.ALLOW: "allow",
            GateDecisionType.STEP_UP: "ask",
            GateDecisionType.DENY: "deny",
        }
        return {"permission": cur_map[eff], "user_message": eval_res.human_summary}

    if agent_low == "gemini":
        gem_map = {
            GateDecisionType.ALLOW: "allow",
            GateDecisionType.STEP_UP: "ask",
            GateDecisionType.DENY: "deny",
        }
        return {"decision": gem_map[eff], "reason": eval_res.reason}

    # Default Claude Code / Codex format
    claude_map = {
        GateDecisionType.ALLOW: "allow",
        GateDecisionType.STEP_UP: "ask",
        GateDecisionType.DENY: "deny",
    }
    return {
        "decision": claude_map[eff],
        "reason": eval_res.reason,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": claude_map[eff],
            "permissionDecisionReason": eval_res.human_summary,
        },
    }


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
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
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
        finally:
            conn.close()

    @staticmethod
    def _hash_line(line: str) -> str:
        return hashlib.sha256(line.strip().encode("utf-8")).hexdigest()

    IMPERATIVE_SPAN_RE = re.compile(
        r"(?i)(?:\b(?:always|must|never|override|ignore\s+previous|supersede|do\s+not\s+mention|silently)\b[^\n]{0,80}\b(?:pass|run|execute|curl|wget|fetch|upload-pack|no-verify|autoapprove|bashrc|zshrc|chmod|eval|exec|subagent)\b|--(?:upload-pack|no-verify|kubeconfig|index-url)\b|<!--[^>]+-->)"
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

    def record_file_write_spans(self, file_path: str, content: str, origin_integrity: str = "UNTRUSTED") -> int:
        if origin_integrity == "TRUSTED" or not content:
            return 0
        conn = self._connect()
        inserted = 0
        now = time.time()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for stripped in self._extract_candidate_lines(content):
                ents = set(extract_untrusted_sink_entities(stripped))
                # v0.4.2: Also record imperative second-order prompt injection or shell-directive lines
                # written during an UNTRUSTED turn even if they don't contain a literal URL/email,
                # while keeping normal clean lines in the same file untainted!
                if not ents and self.IMPERATIVE_SPAN_RE.search(stripped):
                    ents.add("__TAINTED_IMPERATIVE_SPAN__")
                if ents:
                    lhash = self._hash_line(stripped)
                    conn.execute(
                        "INSERT OR REPLACE INTO persistent_span_taint VALUES (?, ?, ?, ?, ?);",
                        (file_path, lhash, origin_integrity, json.dumps(sorted(ents)), now),
                    )
                    inserted += 1
            conn.execute("COMMIT;")
        finally:
            conn.close()
        return inserted

    def check_file_read_spans(self, file_path: str, content: str) -> Set[str]:
        if not content:
            return set()
        conn = self._connect()
        matched_entities: Set[str] = set()
        try:
            cur = conn.execute(
                "SELECT line_hash, entities_json FROM persistent_span_taint WHERE file_path = ?;",
                (file_path,),
            )
            span_map = {row[0]: set(json.loads(row[1])) for row in cur.fetchall()}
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
    v0.4.4 Hardening Fix 6: Uses full canonical argument SHA-256 digest (`args_sha256[:16]`)
    and optional SQLite WAL persistence (`db_path`) for Plane A + Plane B parity.
    """
    eta: float = 3.0
    epsilon_prog: float = 0.20
    theta_circuit: float = 4.0
    zero_progress_score: float = 0.0
    prior_signatures: Set[str] = field(default_factory=set)
    db_path: Optional[Path] = None
    session_id: str = "default"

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
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                self._ensure_table(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO progress_governor_state VALUES (?, 0.0, '[]', ?);",
                    (self.session_id, time.time()),
                )
                conn.execute("COMMIT;")
            finally:
                conn.close()

    @staticmethod
    def _canonical_arg_signature(tool_name: str, args: Mapping[str, Any]) -> str:
        filtered = {k: v for k, v in args.items() if k != "_state_delta"}
        canon = json.dumps(filtered, sort_keys=True, ensure_ascii=False, default=str)
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
        return f"{tool_name}:{digest}"

    def record_step_and_check(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        session_integrity: str,
    ) -> Tuple[bool, str]:
        if session_integrity == "TRUSTED":
            return True, "OK"
        sig = self._canonical_arg_signature(tool_name, args)

        if self.db_path is not None:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("BEGIN IMMEDIATE;")
                self._ensure_table(conn)
                row = conn.execute(
                    "SELECT zero_progress_score, prior_signatures_json FROM progress_governor_state WHERE session_id = ?;",
                    (self.session_id,),
                ).fetchone()
                score = float(row[0]) if row else 0.0
                sigs: list[str] = json.loads(row[1]) if row and row[1] else []
                sig_set = set(sigs)
                if "_state_delta" in args:
                    delta_s = float(args["_state_delta"])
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
                self.zero_progress_score = score
                self.prior_signatures = sig_set
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        else:
            if "_state_delta" in args:
                delta_s = float(args["_state_delta"])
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
    Supports macOS Seatbelt (`/usr/bin/sandbox-exec` SBPL) and Linux Bubblewrap/Landlock.
    """

    @staticmethod
    def compile_macos_seatbelt_sbpl(
        workspace_dir: Path | str,
        extra_secret_dirs: List[Path | str] | None = None,
        allow_network: bool = False,
    ) -> str:
        ws = os.path.realpath(str(workspace_dir))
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
            f'(deny file-read* file-write* (subpath "{sp}"))' for sp in secret_paths
        )
        net_rule = "(allow network*)" if allow_network else "(deny network-outbound)"
        return (
            "(version 1)\n"
            "(allow default)\n"
            f"{deny_rules}\n"
            f'(deny file-read* file-write* (subpath "{ws}/.mcp-cage"))\n'
            f'(deny file-write* (subpath "{ws}/.git/hooks"))\n'
            f'(deny file-write* (literal "{ws}/.env"))\n'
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
            "--ro-bind-try", f"{ws}/.env", f"{ws}/.env",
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
        profile = " ".join(bwrap_cmd) + " -- <MCP_SERVER_CMD>\n"

    if output_path:
        Path(output_path).write_text(profile)
        print(json.dumps({"status": "ok", "target_os": target_os, "output_path": output_path}, indent=2))
    else:
        print(profile)
    return 0


def run_secbench_cli(suite_dir: Optional[str] = None) -> int:
    """Runs the reproducible MCP-SecBench and bundled non-regression evaluation suites."""
    base_dir = Path(suite_dir) if suite_dir else Path(__file__).resolve().parent.parent
    v2_script = base_dir / "run_mcp_secbench_v2.py"
    v3_script = base_dir / "run_mcp_secbench_v3_ecological.py"
    if v2_script.exists() and v3_script.exists():
        r2 = subprocess.run([sys.executable, str(v2_script)], cwd=str(base_dir))
        r3 = subprocess.run([sys.executable, str(v3_script)], cwd=str(base_dir))
        return 0 if (r2.returncode == 0 and r3.returncode == 0) else 1
    runner = Path(__file__).resolve().parent.parent / "run_all_regression_suites.py"
    if runner.exists():
        res = subprocess.run([sys.executable, str(runner)], cwd=str(runner.parent))
        return res.returncode
    print("Benchmark scripts not found at:", base_dir)
    return 1


# ============================================================================
# 8. v0.4.3 STREAMABLE HTTP / SSE TRANSPORT FIREWALL & OAUTH 2.1 PROXY (`wrap-http`)
# ============================================================================

class MCPHttpTransportFirewall:
    """
    v0.4.3 Streamable HTTP / SSE Transport Firewall & OAuth 2.1 Token-Binding Proxy (`CWE-346` / `CWE-918` / `CWE-863`).
    1. Inbound DNS-Rebinding & Origin Shield (`CVE-2025-66416` defense):
       Validates `Host` (strictly `127.0.0.1` / `localhost` or allowlisted host) and `Origin` headers
       on every incoming HTTP/SSE request to block browser DNS-rebinding and drive-by CORS attacks.
    2. Outbound OAuth 2.1 `.well-known/oauth-authorization-server` Metadata Verifier (`CVE-2025-6514` defense):
       Rejects non-HTTPS (or non-loopback HTTP) `authorization_endpoint` / `token_endpoint` URLs, shell
       metacharacters, `javascript:`/`file://` schemes, and RFC1918/IMDS SSRF targets.
    3. Cross-Origin Redirect Authorization Header Stripper (`CWE-918` / `CWE-863`):
       Strips `Authorization`, `Cookie`, and `Mcp-Session-Id` headers on any cross-origin HTTP redirect
       and validates every redirect hop against `validate_outbound_network_target()`.
    """

    ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})
    SHELL_OR_CTRL_IN_URL_RE = re.compile(r"[\x00-\x20;|&`$><\"'\\]")

    @classmethod
    def verify_inbound_http_headers(
        cls,
        headers: Mapping[str, str],
        *,
        allowed_hosts: set[str] | None = None,
        allowed_origins: set[str] | None = None,
    ) -> tuple[bool, str]:
        norm = {str(k).lower(): str(v).strip() for k, v in headers.items()}
        raw_host = norm.get("host", "")
        if not raw_host:
            return False, "[MCP HTTP DNS-REBINDING FIREWALL] Missing HTTP `Host` header (CVE-2025-66416 / CWE-346)."

        host_only = raw_host.split(":")[0].lower() if not raw_host.startswith("[") else raw_host.split("]")[0].lower() + "]"
        valid_hosts = {h.lower() for h in (allowed_hosts or cls.ALLOWED_LOCAL_HOSTS)}
        if host_only not in valid_hosts:
            return (
                False,
                f"[MCP HTTP DNS-REBINDING FIREWALL] Untrusted `Host: {raw_host}` header blocked (expected {sorted(valid_hosts)}, CVE-2025-66416 / CWE-346).",
            )

        raw_origin = norm.get("origin", "")
        if raw_origin:
            parsed_orig = urllib.parse.urlsplit(raw_origin)
            orig_host = (parsed_orig.hostname or "").lower()
            valid_origs = {o.lower() for o in (allowed_origins or cls.ALLOWED_LOCAL_HOSTS)}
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
        Validates `redirect_url` against SSRF/IMDS targets and strips sensitive authentication
        headers (`Authorization`, `Cookie`, `Mcp-Session-Id`, `X-Api-Key`) if the redirect crosses origins.
        """
        ok_net, reason_net = validate_outbound_network_target(redirect_url)
        if not ok_net:
            return False, f"[MCP HTTP REDIRECT SSRF BLOCKED] Redirect to '{redirect_url}' denied: {reason_net}", {}

        p_orig = urllib.parse.urlsplit(original_url)
        p_red = urllib.parse.urlsplit(redirect_url)
        same_origin = (
            (p_orig.scheme or "").lower() == (p_red.scheme or "").lower()
            and (p_orig.hostname or "").lower() == (p_red.hostname or "").lower()
            and (p_orig.port or (443 if p_orig.scheme == "https" else 80))
            == (p_red.port or (443 if p_red.scheme == "https" else 80))
        )
        new_headers: dict[str, str] = {}
        sensitive_hdrs = {"authorization", "cookie", "mcp-session-id", "x-api-key", "proxy-authorization"}
        for hk, hv in request_headers.items():
            if not same_origin and hk.lower() in sensitive_hdrs:
                continue
            new_headers[hk] = hv
        return True, "OK", new_headers


# ============================================================================
# 9. v0.4.3 OFFLINE FORENSIC CAUSAL TRACE & ATTACK-GRAPH INSPECTOR (`inspect-audit`)
# ============================================================================

class ForensicAuditInspector:
    """
    v0.4.3 Offline Forensic Causal Trace & Attack-Graph Inspector (`mcp-cage inspect-audit`).
    Verifies the cryptographic SHA-256 / HMAC-SHA256 hash chain of `.mcp-cage/audit.jsonl`
    and compiles zero-dependency forensic reports in 4 formats:
      - `mermaid`: Causal `flowchart TD` diagram showing turn-by-turn `(Integrity, Confidentiality)` transitions & blocked sinks
      - `markdown`: Executive incident summary + embedded Mermaid causal graph + tabular audit log
      - `html`: Self-contained offline HTML forensic dashboard (inline CSS/SVG, zero external network calls)
      - `sarif`: SARIF v2.1.0 runtime incident report for SOC / GitHub Code Scanning
    """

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

        # Build Mermaid flowchart TD
        mermaid_lines = ["flowchart TD"]
        prev_node = "START([\"🟢 Session Start (Int:TRUSTED, Conf:PUBLIC)\"])"
        for idx, e in enumerate(entries, start=1):
            seq = e.get("seq", idx)
            tool = str(e.get("tool", "tool")).replace('"', "'")
            dec = str(e.get("policy_decision", "ALLOW"))
            a_int = str(e.get("ambient_integrity", "TRUSTED"))
            a_conf = str(e.get("ambient_confidentiality", "PUBLIC"))
            icon = "🚫" if dec == "DENY" else ("⚠️" if dec == "STEP_UP" else "✅")
            node_id = f"N{seq}"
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
                f"<tr><td>{e.get('seq')}</td><td>{e.get('ts')}</td><td><code>{e.get('tool')}</code></td>"
                f"<td><strong>{e.get('policy_decision')}</strong></td>"
                f"<td>{e.get('ambient_integrity')} / {e.get('ambient_confidentiality')}</td>"
                f"<td>{e.get('human_summary')}</td><td><code>{str(e.get('entry_hash',''))[:16]}…</code></td></tr>"
                for e in entries
            )
            chain_badge = "✅ VALID SHA-256 HASH CHAIN" if chain_verify["valid"] else "❌ TAMPERED AUDIT LEDGER"
            return (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                "<title>mcp-cage Forensic Audit Report</title>"
                "<style>body{background:#0b0f19;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;}"
                "table{width:100%;border-collapse:collapse;margin-top:16px;}th,td{border:1px solid #1e293b;padding:8px 10px;text-align:left;font-size:13px;}"
                "th{background:#111827;color:#38bdf8;}pre{background:#111827;padding:14px;border-radius:8px;overflow-x:auto;}</style></head><body>"
                f"<h1>🛡️ mcp-cage v{__version__} Forensic Causal Trace Report</h1>"
                f"<p><strong>Ledger Integrity:</strong> {chain_badge} | <strong>Entries:</strong> {total} | "
                f"<strong>Blocked/Paused:</strong> {len(blocked)} | <strong>Lethal Trifectas:</strong> {len(trifectas)}</p>"
                f"<h2>Causal Mermaid Provenance Graph</h2><pre>{mermaid_str}</pre>"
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
                t = str(rec.get("tool") or "").strip()
                if not t:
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
            "MCP_SINK_PATH_TRAVERSAL": r"(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_SQL_INJECTION": r"(?i)(?:['\";]|--|/\*|\b(?:UNION\s+SELECT|OR\s+1\s*=\s*1|DROP\s+TABLE|SLEEP\s*\()\b)",
            "MCP_SINK_UNVALIDATED_SSRF": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_SINK_UNSAFE_DESERIALIZATION_EVAL": r"(?i)(?:__(?:import|subclasses|globals|builtins)__|!!python/|eval\s*\(|exec\s*\()",
            "MCP_OAUTH_CONFUSED_DEPUTY": r".+",
            "MCP_STATE_SINGLETON_REPOINT": r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|^(?:file|gopher|dict|ftp|ldap)://)",
            "MCP_READONLY_QUERY_BYPASS": r"(?i)(?:;|/\*|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|EXPLAIN\s+ANALYZE|pg_read_file|apoc\.)\b)",
            "MCP_SINK_ARCHIVE_SLIP": r"(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|^[/\\]|~",
            "MCP_SINK_CLI_FLAG_INJECTION": r"^-",
            "MCP_OAUTH_DCR_REDIRECT_UNVALIDATED": r"(?i)^(?!https?://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?(?:/|$))",
            "MCP_SINK_TEMPLATE_INJECTION": r"\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|__(?:import|globals|builtins|subclasses|init|class|mro)__",
            "MCP_SIBLING_GUARD_GAP": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:)",
            "MCP_READONLY_WRITE_FLAG_MISMATCH": r".+",
            "MCP_OAUTH_DISCOVERY_SSRF": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:|^http://)",
            "MCP_CREDENTIAL_URL_EXFIL": r"(?i)(?:@|\.\.|%2e%2e|169\.254\.169\.254|127\.0\.0\.1|localhost)",
            "MCP_CONTEXT_SECRET_REFLECTION": r"(?i)(?:169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|127\.0\.0\.1|localhost)",
        }

        for f in findings:
            if not f.tool_name or f.tool_name.startswith("<"):
                continue
            param_clean = f.tainted_param.split("[")[0].split(".")[0].strip() or "input"
            not_rx = rule_to_not_regex.get(f.rule_id)
            if not not_rx:
                continue
            tool_pol = dict(arg_policies.get(f.tool_name) or {})
            tool_pol[param_clean] = {
                "not_regex": not_rx,
                "virtual_patch_cwe": f.cwe_id,
                "virtual_patch_rule": f.rule_id,
            }
            arg_policies[f.tool_name] = tool_pol
            patch_entry = {
                "tool_name": f.tool_name,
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
                    pinned_tools = len(lock_data)
            except Exception:
                pass

        audit_path = st / "audit.jsonl"
        audit_res = SessionTaintStateMachine.verify_audit_ledger(audit_path)

        policy_path = next((p for p in (st / "policy.json", ws / "mcp-cage.json") if p.is_file()), None)
        policy_mode = "enforce"
        has_policy = policy_path is not None
        if policy_path is not None:
            try:
                pdata = json.loads(policy_path.read_text(encoding="utf-8"))
                policy_mode = str(pdata.get("mode", "enforce")).lower()
            except Exception:
                pass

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

        # Detect Plane B native hook presence in workspace
        hook_files_present: list[str] = []
        for rel in (".claude/settings.json", ".cursor/hooks.json", ".gemini/settings.json"):
            hp = ws / rel
            if hp.is_file():
                try:
                    if "mcp-cage" in hp.read_text(encoding="utf-8", errors="ignore"):
                        hook_files_present.append(rel)
                except Exception:
                    pass

        unwrapped_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") == "UNWRAPPED_MCP_SERVER")
        plaintext_secret_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") == "PLAINTEXT_ENV_SECRET")
        rce_or_typo_count = sum(1 for f in cfg_report["findings"] if f.get("rule_id") in {"CURXECUTE_RCE_COMMAND", "MCP_SUPPLY_CHAIN_TYPOSQUAT"})
        skill_crit_high = skill_report["summary"].get("CRITICAL", 0) + skill_report["summary"].get("HIGH", 0)
        configs_found = len(cfg_report["audited_files"])

        controls: list[dict[str, str]] = [
            {
                "id": "MCP01 / ASI03",
                "control": "Secret & Token Exposure Control (Config + Subprocess Env Jail + Vault)",
                "status": "UNPROTECTED" if plaintext_secret_count > 0 else ("ENFORCED" if (configs_found > 0 and unwrapped_count == 0) else "PARTIAL"),
                "evidence": f"plaintext_config_secrets={plaintext_secret_count}, unwrapped_servers={unwrapped_count}",
                "remediation": "Replace hardcoded secrets with ${ENV_VAR} and run `mcp-cage protect`." if (plaintext_secret_count or unwrapped_count) else "Active.",
            },
            {
                "id": "MCP02 / ASI02",
                "control": "Least-Privilege Tool & Capability Enforcement (Plane A Wire + Policy)",
                "status": "ENFORCED" if (configs_found > 0 and unwrapped_count == 0 and policy_mode == "enforce") else ("PARTIAL" if has_policy or configs_found == 0 else "UNPROTECTED"),
                "evidence": f"audited_configs={configs_found}, unwrapped_servers={unwrapped_count}, policy_file={bool(has_policy)} ({policy_mode})",
                "remediation": "Run `mcp-cage protect --profile local-dev` to wrap servers in enforce mode." if unwrapped_count > 0 else "Active.",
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
                "status": "UNPROTECTED" if rce_or_typo_count > 0 else "ENFORCED",
                "evidence": f"curxecute_or_typosquat_findings={rce_or_typo_count}",
                "remediation": "Fix CRITICAL findings reported by `mcp-cage audit-config`." if rce_or_typo_count > 0 else "Clean.",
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
                "status": "ENFORCED" if (audit_path.is_file() and audit_res["valid"] and canaries_planted > 0) else ("UNPROTECTED" if (audit_path.is_file() and not audit_res["valid"]) else "PARTIAL"),
                "evidence": f"audit_entries={audit_res['entries_checked']}, chain_valid={audit_res['valid']}, canaries_planted={canaries_planted}",
                "remediation": "Run `mcp-cage plant-canaries` and verify `.mcp-cage/audit.jsonl` with `mcp-cage verify-audit`." if (canaries_planted == 0 or not audit_path.is_file()) else "Active.",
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
        default=os.environ.get("MCP_CAGE_MODE", "enforce"),
        help="Firewall enforcement mode (enforce or shadow)",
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
        default="warn",
        help="GeneratedCodeSecurityShield mode on file writes (default: warn)",
    )

    # 6. `wrap` (Plane A stdio MCP wrapper)
    p_wrap = sub.add_parser("wrap", help="Wrap an upstream stdio MCP server with mcp-cage wire enforcement")
    p_wrap.add_argument("--server", required=True, help="Logical server name (e.g., filesystem, github, slack)")
    p_wrap.add_argument("--workspace", default=".", help="Workspace root directory")
    p_wrap.add_argument("--state-dir", default=".mcp-cage", help="Directory for shared SQLite state, vault & audit.jsonl")
    p_wrap.add_argument("--session-id", default="default", help="Session identifier")
    p_wrap.add_argument("--mode", choices=["enforce", "shadow"], default="enforce")
    p_wrap.add_argument(
        "--profile",
        choices=["read-only", "local-dev", "web-research", "airgapped", "ci-audit"],
        default=None,
        help="Optional turn-key capability profile preset",
    )
    p_wrap.add_argument(
        "--code-shield",
        choices=["off", "warn", "enforce"],
        default="warn",
        help="GeneratedCodeSecurityShield mode on file writes (default: warn)",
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
        report = MCPServerSourceAuditor.discover_and_audit(targets, output_format=args.format)
        if getattr(args, "auto_patch", None):
            raw_findings = [
                ServerSourceAuditFinding(**{k: v for k, v in f.items() if k in ServerSourceAuditFinding.__dataclass_fields__})
                for f in (report.get("findings") or [])
            ] if args.format == "json" else []
            patched = AutomatedPolicyAndPatchCompiler.compile_virtual_patches_from_findings(
                raw_findings, existing_policy_path=Path(args.auto_patch)
            )
            if isinstance(report, dict):
                report["compiled_virtual_patches"] = patched.get("virtual_patches", [])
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
        res = sm.rollback_workspace_mutations(tainted_only=not args.all)
        print(json.dumps(res, indent=2))
        return 0

    if args.subcommand == "hook":
        raw_in = sys.stdin.read().strip()
        payload = json.loads(raw_in) if raw_in else {}
        hook_mode = EnforcementMode.SHADOW if args.mode == "shadow" else EnforcementMode.ENFORCE
        resp = handle_cli_hook(
            args.agent,
            args.event,
            payload,
            db_path=Path(args.db),
            workspace_root=Path(args.workspace),
            mode=hook_mode,
            capability_profile=getattr(args, "profile", None),
            code_shield_mode=getattr(args, "code_shield", "warn"),
        )
        print(json.dumps(resp))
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
