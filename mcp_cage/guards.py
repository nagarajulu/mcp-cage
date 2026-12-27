"""
`mcp_cage.guards` — Empirical CWE Wire-Level Argument Guards (`StandardArgGuards`),
Workspace Jail Confinement (`is_safe_workspace_path`), Resource URI Jail, and Outbound
SSRF / DNS Entropy Validation (`validate_outbound_network_target`).
"""

from __future__ import annotations

import ast
import base64
import codecs
import html
import ipaddress
import json
import math
import os
import re
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Mapping

from mcp_cage._primitives import (
    BASE64_EXFIL_LABEL_RE,
    HEX_EXFIL_LABEL_RE,
    REMOTE_PIPE_EXEC_RE,
    bigram_transition_plausibility,
    iterative_fixed_point_unquote,
    shannon_entropy,
)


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
                        if REMOTE_PIPE_EXEC_RE.search(match.group(0)[2:-1]):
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


endpoint_repoint_guard = StandardArgGuards.endpoint_repoint_guard
make_endpoint_repoint_guard = StandardArgGuards.make_endpoint_repoint_guard
path_command_substitution_guard = StandardArgGuards.path_command_substitution_guard
url_path_segment_guard = StandardArgGuards.url_path_segment_guard
cli_flag_injection_guard = StandardArgGuards.cli_flag_injection_guard
sql_safety_guard = StandardArgGuards.sql_safety_guard
mqtt_topic_wildcard_guard = StandardArgGuards.mqtt_topic_wildcard_guard

__all__ = [
    "CLOUD_METADATA_HOSTS",
    "DANGEROUS_URI_SCHEMES",
    "DNS_CMD_HOST_RE",
    "LOCAL_DIR_ONLY_KEYS",
    "LOOPBACK_HOSTNAMES",
    "POSIX_CMD_SUBST_RE",
    "PROTECTED_DOTFILE_WRITE_PATTERNS",
    "StandardArgGuards",
    "URL_IN_TEXT_RE",
    "WORKSPACE_PATH_KEYS",
    "cli_flag_injection_guard",
    "endpoint_repoint_guard",
    "is_safe_workspace_path",
    "iterative_fixed_point_unquote",
    "make_endpoint_repoint_guard",
    "make_ssrf_and_dns_guard",
    "make_workspace_path_guard",
    "mqtt_topic_wildcard_guard",
    "path_command_substitution_guard",
    "sql_safety_guard",
    "url_path_segment_guard",
    "validate_outbound_network_target",
]
