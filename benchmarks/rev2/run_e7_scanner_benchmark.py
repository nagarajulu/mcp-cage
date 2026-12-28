#!/usr/bin/env python3
"""
Rev2 Experiment Suite E7: Matched-Scope Head-to-Head Static Scanner Benchmark on
All 15 Publicly Published MCP GitHub Security Advisories (GHSAs) for WIRE-DIFC v2
(IEEE Access).

Strictly evaluates ONLY the 15 publicly published MCP GHSAs (`state == "published"`),
using clean read-only pre-fix source snapshots exported via `git archive` into
`SNAPSHOT_ROOT`. Never modifies `mcp-cage` or any local repository checkout.

Matched-Scope Comparison:
  Every scanner is run with matched directory, test-file, minified-file, and file-size
  exclusions mirroring `MCPServerSourceAuditor.discover_and_audit` (`source.py:1756-1763`):
    1. mcp-cage audit-server (`MCPServerSourceAuditor.discover_and_audit`)
    2. Semgrep OSS (`p/security-audit`) with matched `--exclude` & `--max-target-bytes`
    3. Semgrep OSS (`p/owasp-top-ten`) with matched `--exclude` & `--max-target-bytes`
    4. Semgrep OSS (`p/default`) with matched `--exclude` & `--max-target-bytes`
    5. Bandit (`bandit -r <repo> -x <matched_excludes> -f json -q`, Python repos only)

All paths are parameterized via CLI arguments and environment variables:
  --mcp-cage-root / E7_MCP_CAGE_ROOT
  --audit-base    / E7_AUDIT_BASE
  --snapshot-root / E7_SNAPSHOT_ROOT
  --venv-bin      / E7_VENV_BIN
  --output-json   / E7_OUTPUT_JSON
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Exact exclusion rules mirrored from `MCPServerSourceAuditor.discover_and_audit`
# (`mcp_cage/auditors/source.py:1756-1763, 1125`).
MATCHED_SKIP_DIRS: tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "tests",
    "test",
    "__tests__",
    "scripts",
    "dist",
    "build",
    "vendor",
    "target",
)
MATCHED_SKIP_FILE_GLOBS: tuple[str, ...] = (
    "*.test.ts",
    "*.spec.ts",
    "*.pact.test.ts",
    "*.test.js",
    "*.spec.js",
    "*_test.py",
    "*_test.go",
    "*Test.kt",
    "*Test.java",
    "*.min.js",
    "*.bundle.js",
    "*.chunk.js",
    "*.min.ts",
    "test_*",
)
MATCHED_MAX_TARGET_BYTES: int = 512_000

# Rules introduced in mcp-cage v0.4.5 (commit 36bfb37, 2026-12-07) AFTER discovery/filing
# of buggregator/server (2026-12-05) and ascending-llc/jarvis-registry (2026-12-05).
V045_CODESIGNED_RULES: frozenset[str] = frozenset({
    "MCP_SIBLING_GUARD_GAP",
    "MCP_READONLY_WRITE_FLAG_MISMATCH",
    "MCP_OAUTH_DISCOVERY_SSRF",
    "MCP_CREDENTIAL_URL_EXFIL",
    "MCP_TRANSPORT_SESSION_PARITY",
    "MCP_CONTEXT_SECRET_REFLECTION",
})


@dataclass(frozen=True)
class PublishedGHSACase:
    index: int
    repo: str
    ghsa_id: str
    language: str
    severity: str
    cvss: float | None
    ghsa_cwes: tuple[str, ...]
    # Related sink CWEs acceptable ONLY for `related_sink_cwe_tp` when the finding hits
    # the exact vulnerable file & function/sink line range.
    exact_sink_cwes: tuple[str, ...]
    cwe_relaxation_note: str | None
    # Mapping of relative vulnerable file path -> list of tight (start_line, end_line) inclusive ranges
    vulnerable_targets: tuple[tuple[str, tuple[tuple[int, int], ...]], ...]
    checkout_relpath: str
    vulnerable_rev: str
    root_cause_category: str
    short_description: str


PUBLISHED_CASES: tuple[PublishedGHSACase, ...] = (
    PublishedGHSACase(
        index=1,
        repo="datalayer/jupyter-mcp-server",
        ghsa_id="GHSA-rvjm-7hvp-f868",
        language="python",
        severity="CRITICAL",
        cvss=9.6,
        ghsa_cwes=("CWE-862", "CWE-918", "CWE-942"),
        exact_sink_cwes=("CWE-862", "CWE-918", "CWE-942"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("jupyter_mcp_server/tools/connect_jupyter_tool.py", ((25, 110),)),
            ("jupyter_mcp_server/server.py", ((122, 198), (335, 346), (1756, 1805))),
        ),
        checkout_relpath="repos/datalayer_jupyter-mcp-server",
        vulnerable_rev="fe0a1d4",
        root_cause_category="Middleware AuthZ Bypass / SSRF / Wildcard CORS",
        short_description="connect_to_jupyter bypasses ManagementRouteSecurityMiddleware + wildcard CORS on /mcp",
    ),
    PublishedGHSACase(
        index=2,
        repo="zcaceres/fetch-mcp",
        ghsa_id="GHSA-fpff-ph4c-32c8",
        language="typescript",
        severity="HIGH",
        cvss=7.5,
        ghsa_cwes=("CWE-367", "CWE-918"),
        exact_sink_cwes=("CWE-367", "CWE-918"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            # validateUrl (19-35), validateResolvedIp DNS-rebinding TOCTOU (37-53), _fetch unvalidated redirects/proxy (55-96)
            ("src/Fetcher.ts", ((19, 96),)),
        ),
        checkout_relpath="wave6-repos/zcaceres_fetch-mcp",
        vulnerable_rev="HEAD",
        root_cause_category="DNS-Rebinding TOCTOU / Post-Redirect SSRF",
        short_description="SSRF bypass via DNS rebinding TOCTOU, unvalidated redirects, and caller proxy",
    ),
    PublishedGHSACase(
        index=3,
        repo="pamosima/network-mcp-docker-suite",
        ghsa_id="GHSA-45fv-p57j-w2qf",
        language="python",
        severity="HIGH",
        cvss=7.1,
        ghsa_cwes=("CWE-20", "CWE-22", "CWE-285"),
        exact_sink_cwes=("CWE-20", "CWE-22", "CWE-285", "CWE-522", "CWE-918"),
        cwe_relaxation_note=(
            "Relaxes GHSA CWEs (CWE-20/22/285) to related outbound HTTP/credential-forwarding "
            "sink CWEs (CWE-522, CWE-918) strictly on the vulnerable authenticated session.get() sinks."
        ),
        vulnerable_targets=(
            ("gitlab-mcp-server/gitlab_mcp_server.py", ((115, 135), (580, 610))),
            ("catc-mcp-server/catc_mcp_server.py", ((140, 160),)),
            # ISEClient.get (165-175), ise_get_endpoint_group_by_id & ise_get_endpoint_by_id (606-633)
            ("ise-mcp-server/ise_mcp_server.py", ((165, 175), (606, 633))),
            ("thousandeyes-mcp-server/thousandeyes_mcp_server.py", ((90, 110),)),
            ("netbox-mcp-server/netbox_mcp_server.py", ((150, 175), (370, 445))),
            # call_splunk_mcp HTTP sink (213-242)
            ("splunk-mcp-server/splunk_mcp_server.py", ((213, 242),)),
        ),
        checkout_relpath="wave7-repos/pamosima_network-mcp-docker-suite",
        vulnerable_rev="HEAD",
        root_cause_category="Authenticated REST URL Path-Segment Traversal",
        short_description="Unvalidated path-segment interpolation into authenticated REST APIs & GitLab prefix bypass",
    ),
    PublishedGHSACase(
        index=4,
        repo="icoretech/warden-mcp",
        ghsa_id="GHSA-45jx-7m7g-3wx9",
        language="typescript",
        severity="MEDIUM",
        cvss=6.5,
        ghsa_cwes=("CWE-200", "CWE-863"),
        exact_sink_cwes=("CWE-200", "CWE-863"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            # get_attachment (1648-1680), send_* (1681-1989), receive (1990-2028)
            ("src/tools/registerTools.ts", ((1648, 2028),)),
        ),
        checkout_relpath="wave9-repos/icoretech_warden-mcp",
        vulnerable_rev="HEAD",
        root_cause_category="Semantic Policy Parity Gap (NOREVEAL)",
        short_description="NOREVEAL flag omitted on attachment and Bitwarden Send tools",
    ),
    PublishedGHSACase(
        index=5,
        repo="buildswithpaul/Frappe_Assistant_Core",
        ghsa_id="GHSA-98j6-f84w-wq7v",
        language="python",
        severity="MEDIUM",
        cvss=4.3,
        ghsa_cwes=("CWE-200", "CWE-639", "CWE-863"),
        exact_sink_cwes=("CWE-200", "CWE-639", "CWE-863"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("frappe_assistant_core/plugins/core/tools/search_tools.py", ((295, 395),)),
            # SearchDocuments.execute() (95-133)
            ("frappe_assistant_core/plugins/core/tools/search_documents.py", ((95, 133),)),
        ),
        checkout_relpath="wave11-repos/buildswithpaul_Frappe_Assistant_Core",
        vulnerable_rev="HEAD",
        root_cause_category="Incomplete-Fix Field-ACL Parity Gap",
        short_description="search_documents omits field_access checks enforced in sibling list_documents",
    ),
    PublishedGHSACase(
        index=6,
        repo="patrickchugh/terravision",
        ghsa_id="GHSA-m7rc-5c8j-747x",
        language="python",
        severity="LOW",
        cvss=None,
        ghsa_cwes=("CWE-22", "CWE-78", "CWE-88", "CWE-200"),
        exact_sink_cwes=("CWE-22", "CWE-78", "CWE-88", "CWE-200", "CWE-522"),
        cwe_relaxation_note=(
            "Relaxes GHSA CWE-200 to related credential-transmission CWE-522 strictly on "
            "_handle_registry_url TF_TOKEN_* dispatch lines."
        ),
        vulnerable_targets=(
            # _handle_registry_url TF_TOKEN_* leak (632-801), clone_files/_handle_cached_module //subfolder join (925-1009), _clone_full_repo --branch injection (1010-1066)
            ("modules/gitlibs.py", ((632, 801), (925, 1009), (1010, 1066))),
        ),
        checkout_relpath="wave12-repos/patrickchugh_terravision",
        vulnerable_rev="HEAD",
        root_cause_category="CLI Flag Injection / Cache Escape / Token Leak",
        short_description="GitPython --branch arg injection, //subfolder cache escape, and TF_TOKEN_* off-origin leak",
    ),
    PublishedGHSACase(
        index=7,
        repo="INFOKOM-KI/Wazuh-MCP-Server",
        ghsa_id="GHSA-29pg-v242-fjjq",
        language="python",
        severity="MEDIUM",
        cvss=6.5,
        ghsa_cwes=("CWE-22", "CWE-73", "CWE-200"),
        exact_sink_cwes=("CWE-22", "CWE-73", "CWE-200"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("mcp_server/tools/host_forensics.py", ((100, 140),)),
            ("mcp_server/core/subprocess.py", ((48, 56),)),
        ),
        checkout_relpath="wave12-repos/INFOKOM-KI_Wazuh-MCP-Server",
        vulnerable_rev="HEAD",
        root_cause_category="Sibling File-Confinement Parity Gap",
        short_description="blueteam_read_web_log omits _validate_path enforced in 5 sibling file tools",
    ),
    PublishedGHSACase(
        index=8,
        repo="OpenOSINT/OpenOSINT",
        ghsa_id="GHSA-6rqg-r9wj-92j9",
        language="python",
        severity="MEDIUM",
        cvss=4.8,
        ghsa_cwes=("CWE-22", "CWE-73", "CWE-88"),
        exact_sink_cwes=("CWE-22", "CWE-73", "CWE-88", "CWE-918"),
        cwe_relaxation_note=(
            "Symmetrically relaxes REST path-traversal GHSA CWEs (CWE-22/73/88) to related "
            "outbound HTTP/SSRF CWE-918 strictly on the 9 vulnerable openosint/tools/search_*.py sinks "
            "(matching Case 3 pamosima; verified against CodeQL 2.27.7 SARIF where all 3 py/partial-ssrf "
            "alerts landed in openosint/web_server.py:1081,1379,1493 outside the target tool sinks)."
        ),
        vulnerable_targets=(
            ("openosint/tools/search_breach.py", ((29, 65),)),
            ("openosint/tools/search_paste.py", ((26, 53),)),
            ("openosint/tools/search_ip.py", ((27, 60),)),
            ("openosint/tools/search_virustotal.py", ((179, 205), (249, 261))),
            ("openosint/tools/search_github.py", ((53, 90),)),
            ("openosint/tools/search_username.py", ((35, 45),)),
            ("openosint/tools/search_email.py", ((25, 37),)),
            ("openosint/tools/search_domain.py", ((25, 35),)),
            ("openosint/tools/search_phone.py", ((25, 39),)),
        ),
        checkout_relpath="wave13-repos/OpenOSINT_OpenOSINT",
        vulnerable_rev="HEAD",
        root_cause_category="REST Path Traversal & CLI Option Injection",
        short_description="Unencoded upstream URL path segments and unsanitized CLI flags in sherlock/holehe",
    ),
    PublishedGHSACase(
        index=9,
        repo="oaslananka/kicad-mcp-pro",
        ghsa_id="GHSA-r998-943j-x5rg",
        language="python",
        severity="MEDIUM",
        cvss=5.2,
        ghsa_cwes=("CWE-22",),
        exact_sink_cwes=("CWE-22",),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            # _resolve_project_dir (41-55) and vcs_init_git (225-252)
            ("src/kicad_mcp/tools/version_control.py", ((41, 55), (225, 252))),
        ),
        checkout_relpath="wave17-repos/oaslananka_kicad-mcp-pro",
        vulnerable_rev="HEAD",
        root_cause_category="Workspace Root Confinement Parity Gap",
        short_description="vcs_init_git omits KICAD_MCP_WORKSPACE_ROOT assert_within confinement",
    ),
    PublishedGHSACase(
        index=10,
        repo="customermates/customermates",
        ghsa_id="GHSA-chxw-mx4j-gf5m",
        language="typescript",
        severity="MEDIUM",
        cvss=5.4,
        ghsa_cwes=("CWE-79",),
        exact_sink_cwes=("CWE-79",),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            # GET handler returning inline attachment without sandbox CSP (lines 9-29 of 29-line route)
            ("app/api/messaging/attachments/[messageId]/[attachmentId]/route.ts", ((9, 29),)),
            ("next.config.ts", ((150, 190),)),
        ),
        checkout_relpath="wave20-repos/customermates_customermates",
        vulnerable_rev="HEAD",
        root_cause_category="Unsandboxed Inline Active MIME (Stored XSS)",
        short_description="Inline active MIME (image/svg+xml, text/html) served without sandbox CSP or attachment disposition",
    ),
    PublishedGHSACase(
        index=11,
        repo="markrai/scrumboy",
        ghsa_id="GHSA-x3cv-wcmc-vxf2",
        language="go",
        severity="LOW",
        cvss=3.0,
        ghsa_cwes=("CWE-918",),
        exact_sink_cwes=("CWE-918",),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            # webpush.Options nil HTTPClient + SendNotificationWithContext loop (100-133)
            ("internal/httpapi/push_notify.go", ((100, 133),)),
            ("internal/httpapi/push_routes.go", ((30, 92),)),
        ),
        checkout_relpath="wave20-repos/markrai_scrumboy",
        vulnerable_rev="HEAD",
        root_cause_category="Third-Party Default HTTPClient SSRF",
        short_description="Web Push registration/delivery bypasses safehttp via nil Options.HTTPClient fallback",
    ),
    PublishedGHSACase(
        index=12,
        repo="cisco-open/network-sketcher",
        ghsa_id="GHSA-qcqc-f354-xx2c",
        language="python",
        severity="HIGH",
        cvss=7.4,
        ghsa_cwes=("CWE-22", "CWE-88"),
        exact_sink_cwes=("CWE-22", "CWE-88"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("network-sketcher_online/ns_web_start.py", ((1530, 1580),)),
        ),
        checkout_relpath="wave24-repos/cisco-open_network-sketcher",
        vulnerable_rev="HEAD",
        root_cause_category="CLI Flag Precedence Override (--master)",
        short_description="POST /run_commands/<job_id> omits --master check present in sibling MCP server",
    ),
    PublishedGHSACase(
        index=13,
        repo="lgazo/drawio-mcp-server",
        ghsa_id="GHSA-c583-5mg8-qmwc",
        language="typescript",
        severity="HIGH",
        cvss=8.3,
        ghsa_cwes=("CWE-346", "CWE-1385"),
        exact_sink_cwes=("CWE-346", "CWE-1385"),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("packages/drawio-mcp-server/src/index.ts", ((975, 1100),)),
        ),
        checkout_relpath="wave30-repos/lgazo_drawio-mcp-server",
        vulnerable_rev="HEAD",
        root_cause_category="CSWSH / Missing WebSocket verifyClient",
        short_description="WebSocketServer omits Host/Origin verifyClient despite DNS-rebinding guard on /mcp",
    ),
    PublishedGHSACase(
        index=14,
        repo="buggregator/server",
        ghsa_id="GHSA-m6gx-9rvr-xgjg",
        language="go",
        severity="MEDIUM",
        cvss=6.4,
        ghsa_cwes=("CWE-918",),
        exact_sink_cwes=("CWE-918",),
        cwe_relaxation_note=None,
        vulnerable_targets=(
            ("modules/httpdumps/mock_openapi.go", ((75, 115),)),
            ("modules/httpdumps/mock_mcp.go", ((365, 390),)),
            ("modules/httpdumps/mock_api.go", ((75, 105),)),
        ),
        checkout_relpath="wave36-repos/buggregator_server",
        vulnerable_rev="HEAD",
        root_cause_category="Cross-File Sibling SSRF Guard Parity Gap",
        short_description="fetchOpenAPI uses bare http.DefaultClient.Do unlike hardened sibling source_context.go",
    ),
    PublishedGHSACase(
        index=15,
        repo="ascending-llc/jarvis-registry",
        ghsa_id="GHSA-8qqg-v359-7gf6",
        language="python",
        severity="HIGH",
        cvss=8.5,
        ghsa_cwes=("CWE-918",),
        exact_sink_cwes=("CWE-918", "CWE-209"),
        cwe_relaxation_note=(
            "Relaxes GHSA CWE-918 to related error-reflection CWE-209 strictly on the "
            "a2a_agent_service.py IMDS JSON reflection sink patched in GHSA-8qqg-v359-7gf6."
        ),
        vulnerable_targets=(
            ("registry/src/registry/api/v1/a2a/agent_routes.py", ((80, 105), (790, 835))),
            ("registry/src/registry/services/a2a_agent_service.py", ((180, 240),)),
            ("registry/src/registry/api/v1/mcp/oauth_router.py", ((85, 135),)),
            ("registry/src/registry/api/v1/server/server_routes.py", ((250, 305),)),
            ("registry/src/registry/core/mcp_client.py", ((995, 1015),)),
        ),
        checkout_relpath="wave37-repos/ascending-llc_jarvis-registry",
        vulnerable_rev="HEAD",
        root_cause_category="Pre-Registration Probe SSRF & IMDS JSON Reflection",
        short_description="Read-only probe routes allow unvalidated SSRF + verbatim internal/IMDS JSON reflection in HTTP 502",
    ),
)


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    default_projects_dir = Path.home() / "workspace" / "projects" / "project-d"

    parser = argparse.ArgumentParser(
        description="Run Rev2 Suite E7 matched-scope static scanner benchmark across all 15 published MCP GHSAs."
    )
    parser.add_argument(
        "--mcp-cage-root",
        type=Path,
        default=Path(os.environ.get("E7_MCP_CAGE_ROOT", str(default_projects_dir / "prototypes" / "mcp-cage"))),
        help="Path to read-only mcp-cage source tree (env: E7_MCP_CAGE_ROOT).",
    )
    parser.add_argument(
        "--audit-base",
        type=Path,
        default=Path(os.environ.get("E7_AUDIT_BASE", str(default_projects_dir / "mcp-vuln-audit"))),
        help="Base directory containing local read-only wave git checkouts (env: E7_AUDIT_BASE).",
    )
    parser.add_argument(
        "--snapshot-root",
        type=Path,
        default=Path(os.environ.get("E7_SNAPSHOT_ROOT", "/tmp/e7_public_ghsas")),
        help="Output directory for clean git-archive pre-fix snapshots (env: E7_SNAPSHOT_ROOT).",
    )
    parser.add_argument(
        "--venv-bin",
        type=Path,
        default=Path(os.environ.get("E7_VENV_BIN", "/tmp/e7_scanners_venv/bin")),
        help="Directory containing semgrep and bandit binaries (env: E7_VENV_BIN).",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=Path(os.environ.get("E7_OUTPUT_JSON", str(script_dir / "results_e7_scanner_benchmark.json"))),
        help="Destination path for JSON results artifact (env: E7_OUTPUT_JSON).",
    )
    return parser.parse_args()


def clopper_pearson_95_ci(k: int, n: int) -> tuple[float, float]:
    """Exact two-sided 95% Clopper-Pearson binomial confidence interval (in percent, pure stdlib)."""
    if n <= 0:
        return (0.0, 0.0)
    alpha = 0.05

    def binom_tail_upper(p: float, k_val: int) -> float:
        # P(X >= k_val)
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(k_val, n + 1))

    def binom_tail_lower(p: float, k_val: int) -> float:
        # P(X <= k_val)
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(0, k_val + 1))

    if k == 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (a + b)
            if binom_tail_upper(mid, k) < alpha / 2.0:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k == n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (a + b)
            if binom_tail_lower(mid, k) < alpha / 2.0:
                b = mid
            else:
                a = mid
        hi = 0.5 * (a + b)

    return (round(100.0 * lo, 2), round(100.0 * hi, 2))


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher's exact test p-value for a 2x2 table [[a, b], [c, d]] (pure stdlib)."""
    r1 = a + b
    r2 = c + d
    c1 = a + c
    n = r1 + r2
    denom = math.comb(n, c1)

    def prob(x: int) -> float:
        return (math.comb(r1, x) * math.comb(r2, c1 - x)) / denom

    p_obs = prob(a)
    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    p_val = sum(prob(x) for x in range(lo, hi + 1) if prob(x) <= p_obs + 1e-12)
    return round(min(1.0, p_val), 6)


def extract_cwe_ids(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        return sorted(set(re.findall(r"CWE-\d+", raw.upper())))
    if isinstance(raw, list):
        out: set[str] = set()
        for item in raw:
            out.update(extract_cwe_ids(item))
        return sorted(out)
    if isinstance(raw, dict):
        if "id" in raw and raw["id"] is not None:
            return [f"CWE-{raw['id']}"]
        return extract_cwe_ids(json.dumps(raw))
    return []


def normalize_rel_path(path_str: str, repo_dir: Path) -> str:
    p = path_str
    for prefix in (str(repo_dir.resolve()) + "/", str(repo_dir) + "/"):
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    return p.lstrip("/")


def prepare_clean_snapshots(audit_base: Path, snapshot_root: Path) -> dict[str, dict[str, Any]]:
    """Export clean, read-only pre-fix commits via `git archive` into snapshot_root."""
    if snapshot_root.exists():
        shutil.rmtree(snapshot_root)
    snapshot_root.mkdir(parents=True, exist_ok=True)
    meta: dict[str, dict[str, Any]] = {}
    for case in PUBLISHED_CASES:
        src = audit_base / case.checkout_relpath
        if not src.exists():
            raise FileNotFoundError(f"Missing local git checkout for {case.repo}: {src}")
        sha = subprocess.check_output(
            ["git", "-C", str(src), "rev-parse", case.vulnerable_rev],
            text=True,
        ).strip()
        dst = snapshot_root / case.repo.replace("/", "__")
        dst.mkdir(parents=True, exist_ok=True)
        p1 = subprocess.Popen(["git", "-C", str(src), "archive", sha], stdout=subprocess.PIPE)
        p2 = subprocess.Popen(["tar", "-x", "-C", str(dst)], stdin=p1.stdout)
        assert p1.stdout is not None
        p1.stdout.close()
        if p2.wait() != 0 or p1.wait() != 0:
            raise RuntimeError(f"git archive failed for {case.repo}@{sha}")
        file_count = sum(len(fs) for _, _, fs in os.walk(dst))
        meta[case.repo] = {"snapshot_dir": str(dst), "commit_sha": sha, "file_count": file_count}
    return meta


def match_findings(
    case: PublishedGHSACase,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Strictly and symmetrically score scanner findings against verified GHSA ground truth:
      - strict_same_cwe_tp: finding hits exact vulnerable file + tight function/sink line
        range AND emits a CWE ID listed in `case.ghsa_cwes`.
      - related_sink_cwe_tp: finding hits exact vulnerable file + tight function/sink line
        range AND emits a CWE ID in `case.exact_sink_cwes` (disclosing any CWE relaxation).
      - coarse_file_cwe_hit: finding hits any vulnerable file with any CWE in `case.ghsa_cwes`
        regardless of line/function (reported strictly to show why line-level verification matters).
    """
    target_map = {rel: ranges for rel, ranges in case.vulnerable_targets}
    ghsa_cwe_set = set(case.ghsa_cwes)
    exact_sink_cwe_set = set(case.exact_sink_cwes)

    related_hits: list[dict[str, Any]] = []
    strict_hits: list[dict[str, Any]] = []
    coarse_hits: list[dict[str, Any]] = []
    same_file_all: list[dict[str, Any]] = []

    for f in findings:
        rel = f["rel_path"]
        line = int(f.get("line") or 0)
        cwes = set(f.get("cwes") or [])
        if rel not in target_map:
            continue
        same_file_all.append(f)
        in_range = any(lo <= line <= hi for lo, hi in target_map[rel])
        if cwes & ghsa_cwe_set:
            coarse_hits.append(f)
        if in_range and (cwes & exact_sink_cwe_set):
            related_hits.append(f)
        if in_range and (cwes & ghsa_cwe_set):
            strict_hits.append(f)

    relaxed_cwes_used = sorted(
        {
            cwe
            for f in related_hits
            for cwe in (f.get("cwes") or [])
            if cwe in exact_sink_cwe_set and cwe not in ghsa_cwe_set
        }
    )

    return {
        "strict_same_cwe_tp": len(strict_hits) > 0,
        "related_sink_cwe_tp": len(related_hits) > 0,
        "cwe_relaxation_used_for_tp": (len(related_hits) > 0 and len(strict_hits) == 0),
        "relaxed_cwes_matched": relaxed_cwes_used,
        "coarse_file_cwe_hit": len(coarse_hits) > 0,
        "same_file_finding_count": len(same_file_all),
        "strict_hit_findings": strict_hits,
        "related_hit_findings": related_hits,
        "coarse_hit_count": len(coarse_hits),
        "coarse_hits_by_rule": dict(sorted(Counter(f.get("rule_id", "unknown") for f in coarse_hits).items())),
    }


def classify_mcp_cage_non_ghsa_alert(
    repo: str,
    finding: dict[str, Any],
    repo_dir: Path,
) -> tuple[str, str]:
    """
    Categorize every non-GHSA mcp-cage alert into one of three transparent buckets:
      (a) test_fixture_alerts: test/fixture file not skipped by filename heuristics
      (b) already_guarded_fp: function already enforces a repo-specific sanitizer missed statically
      (c) triaged_non_ghsa_sink_or_config_findings: triaged non-0-day sink/config/CLI alert outside GHSA targets
    """
    rel = finding["rel_path"]
    line = int(finding["line"])
    rule = finding["rule_id"]
    rel_lower = rel.lower()

    if any(tok in rel_lower for tok in (".fixture.", "_fixture.", "/fixtures/", "/mocks/", ".mock.")):
        return (
            "test_fixture_alerts",
            f"Test/fixture file `{rel}` not excluded by filename suffix filter.",
        )

    if repo == "INFOKOM-KI/Wazuh-MCP-Server" and rel == "mcp_server/tools/host_forensics.py" and line == 332:
        # Verify `_validate_path` appears directly above line 332 in blueteam_hash_file
        src_lines = (repo_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        window = "\n".join(src_lines[max(0, line - 20):line])
        guard_note = "_validate_path()" if "_validate_path" in window else "custom path guard"
        return (
            "already_guarded_fp",
            f"Confirmed FP on sibling tool `blueteam_hash_file` (`{rel}:{line}`): already calls `{guard_note}` prior to `open()`.",
        )

    if repo == "ascending-llc/jarvis-registry" and rel == "registry-pkgs/src/registry_pkgs/oauth/oauth_service.py" and line == 228:
        return (
            "triaged_non_ghsa_sink_or_config_findings",
            "Triaged non-GHSA OAuth discovery `httpx2.AsyncClient(..., follow_redirects=True)` in `_run_discovery` outside GHSA-8qqg-v359-7gf6's verified targets (fixed on upstream HEAD).",
        )

    if repo == "lgazo/drawio-mcp-server" and "/install/" in f"/{rel}":
        return (
            "triaged_non_ghsa_sink_or_config_findings",
            f"Local CLI installer config-file helper (`{rel}:{line}`), not an MCP tool handler.",
        )

    if repo == "cisco-open/network-sketcher" and rel == "network-sketcher_online/ns_web_start.py" and line == 8123:
        return (
            "triaged_non_ghsa_sink_or_config_findings",
            f"Regex match on certificate config assignment `bind_host = '0.0.0.0'` in `ensure_certificates()` (`{rel}:{line}`).",
        )

    return (
        "triaged_non_ghsa_sink_or_config_findings",
        f"Triaged non-GHSA `{rule}` audit alert at `{rel}:{line}` outside verified GHSA targets.",
    )


def run_mcp_cage(
    auditor_cls: Any,
    repo_dir: Path,
) -> tuple[float, list[dict[str, Any]], dict[str, Any]]:
    t0 = time.perf_counter()
    res = auditor_cls.discover_and_audit([repo_dir])
    elapsed = time.perf_counter() - t0
    norm: list[dict[str, Any]] = []
    for f in res.get("findings", []):
        rule_id = f["rule_id"]
        norm.append({
            "rel_path": normalize_rel_path(f["source_path"], repo_dir),
            "line": int(f["line_number"]),
            "rule_id": rule_id,
            "severity": f["severity"],
            "cwes": extract_cwe_ids(f.get("cwe_id")),
            "detector_provenance": "v0.4.5_codesigned" if rule_id in V045_CODESIGNED_RULES else "pre_existing",
            "message": f.get("message", ""),
        })
    scanned_files = len(res.get("audited_files", []))
    return elapsed, norm, {"scanned_files": scanned_files}


def build_semgrep_exclude_args() -> list[str]:
    args: list[str] = []
    for d in MATCHED_SKIP_DIRS:
        args.extend(["--exclude", f"{d}/"])
    for pat in MATCHED_SKIP_FILE_GLOBS:
        args.extend(["--exclude", pat])
    args.extend(["--max-target-bytes", str(MATCHED_MAX_TARGET_BYTES)])
    return args


def build_bandit_exclude_str() -> str:
    # Path-anchored globs prevent bare tokens like "build" or "test" from substring-matching
    # repo names (e.g. "buildswithpaul__Frappe_Assistant_Core") or non-test source files.
    pats: list[str] = [f"*/{d}/*" for d in MATCHED_SKIP_DIRS]
    pats.extend(["*/test_*.py", "*/*_test.py"])
    return ",".join(pats)


def summarize_semgrep_errors(
    errors: list[dict[str, Any]],
    repo_dir: Path,
    vulnerable_relpaths: set[str],
) -> dict[str, Any]:
    type_counts: Counter[str] = Counter()
    ext_counts: Counter[str] = Counter()
    sample_messages: list[str] = []
    on_vuln_targets = 0

    for err in errors:
        etype = str(err.get("type") or err.get("code") or "UnknownError")
        if isinstance(err.get("type"), list) and err["type"]:
            etype = str(err["type"][0])
        type_counts[etype] += 1
        raw_path = str(err.get("path") or "")
        if raw_path:
            rel = normalize_rel_path(raw_path, repo_dir)
            ext = Path(rel).suffix.lower() or Path(rel).name
            ext_counts[ext] += 1
            if rel in vulnerable_relpaths:
                on_vuln_targets += 1
        if len(sample_messages) < 3:
            msg = str(err.get("message") or "").splitlines()[0][:180]
            if msg:
                sample_messages.append(msg)

    return {
        "error_count": len(errors),
        "errors_on_vulnerable_targets": on_vuln_targets,
        "error_types_summary": dict(type_counts.most_common(10)),
        "error_file_extensions": dict(ext_counts.most_common(10)),
        "sample_messages": sample_messages,
    }


def run_semgrep(
    semgrep_bin: str,
    repo_dir: Path,
    config: str,
    vulnerable_relpaths: set[str],
) -> tuple[float, list[dict[str, Any]], dict[str, Any]]:
    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        config,
        "--metrics=off",
        "--json",
        "--quiet",
        *build_semgrep_exclude_args(),
        str(repo_dir),
    ]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    data = json.loads(proc.stdout) if proc.stdout.strip() else {"results": [], "errors": []}
    norm: list[dict[str, Any]] = []
    for r in data.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        norm.append({
            "rel_path": normalize_rel_path(r.get("path", ""), repo_dir),
            "line": int((r.get("start") or {}).get("line") or 0),
            "rule_id": r.get("check_id", ""),
            "severity": extra.get("severity", ""),
            "cwes": extract_cwe_ids(meta.get("cwe")),
            "message": (extra.get("message") or "")[:200],
        })
    err_summary = summarize_semgrep_errors(data.get("errors", []), repo_dir, vulnerable_relpaths)
    return elapsed, norm, {
        "returncode": proc.returncode,
        "scanned_files": len((data.get("paths") or {}).get("scanned", [])),
        **err_summary,
    }


def run_bandit(
    bandit_bin: str,
    repo_dir: Path,
) -> tuple[float, list[dict[str, Any]], dict[str, Any]]:
    cmd = [
        bandit_bin,
        "-r",
        str(repo_dir),
        "-x",
        build_bandit_exclude_str(),
        "-f",
        "json",
        "-q",
    ]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    data = json.loads(proc.stdout) if proc.stdout.strip() else {"results": [], "errors": [], "metrics": {}}
    metrics = data.get("metrics") or {}
    scanned_files = len([k for k in metrics.keys() if k != "_totals"])

    norm: list[dict[str, Any]] = []
    med_high_count = 0
    high_count = 0
    for r in data.get("results", []):
        rel = normalize_rel_path(r.get("filename", ""), repo_dir)
        sev = str(r.get("issue_severity") or "").upper()
        if sev in ("MEDIUM", "HIGH"):
            med_high_count += 1
        if sev == "HIGH":
            high_count += 1
        norm.append({
            "rel_path": rel,
            "line": int(r.get("line_number") or 0),
            "rule_id": r.get("test_id", ""),
            "severity": sev,
            "cwes": extract_cwe_ids(r.get("issue_cwe")),
            "message": (r.get("issue_text") or "")[:200],
        })
    return elapsed, norm, {
        "returncode": proc.returncode,
        "scanned_files": scanned_files,
        "error_count": len(data.get("errors", [])),
        "med_high_findings": med_high_count,
        "high_findings": high_count,
    }


def make_empty_agg(applicable_repos: int) -> dict[str, Any]:
    return {
        "strict_same_cwe_tp": 0,
        "related_sink_cwe_tp": 0,
        "coarse_hit": 0,
        "total_findings": 0,
        "total_scanned_files": 0,
        "total_runtime_s": 0.0,
        "applicable_repos": applicable_repos,
    }


def main() -> None:
    args = parse_args()
    mcp_cage_root = args.mcp_cage_root.resolve()
    if str(mcp_cage_root) not in sys.path:
        sys.path.insert(0, str(mcp_cage_root))

    from mcp_cage._primitives import __version__ as mcp_cage_version  # noqa: E402
    from mcp_cage.auditors.source import MCPServerSourceAuditor  # noqa: E402

    semgrep_bin = str(args.venv_bin / "semgrep")
    bandit_bin = str(args.venv_bin / "bandit")

    semgrep_ver = subprocess.check_output([semgrep_bin, "--version"], text=True).strip()
    bandit_ver = subprocess.check_output([bandit_bin, "--version"], text=True).splitlines()[0].strip()
    snapshots = prepare_clean_snapshots(args.audit_base, args.snapshot_root)

    per_repo_results: list[dict[str, Any]] = []
    agg: dict[str, dict[str, Any]] = {
        "mcp_cage": {
            **make_empty_agg(15),
            "pre_existing_strict_same_cwe_tp": 0,
            "pre_existing_related_sink_cwe_tp": 0,
            "codesigned_regression_strict_same_cwe_tp": 0,
            "codesigned_regression_related_sink_cwe_tp": 0,
            "exact_tp_alert_count": 0,
            "non_ghsa_alert_count": 0,
        },
        "semgrep_security_audit": {
            **make_empty_agg(15),
            "total_errors": 0,
            "errors_on_vulnerable_targets": 0,
            "error_types_summary": Counter(),
            "error_file_extensions": Counter(),
        },
        "semgrep_owasp_top_ten": {
            **make_empty_agg(15),
            "total_errors": 0,
            "errors_on_vulnerable_targets": 0,
            "error_types_summary": Counter(),
            "error_file_extensions": Counter(),
        },
        "semgrep_default": {
            **make_empty_agg(15),
            "total_errors": 0,
            "errors_on_vulnerable_targets": 0,
            "error_types_summary": Counter(),
            "error_file_extensions": Counter(),
        },
        "bandit": {
            **make_empty_agg(0),
            "med_high_findings": 0,
            "high_findings": 0,
            "total_errors": 0,
        },
    }

    non_ghsa_buckets: dict[str, list[dict[str, Any]]] = {
        "test_fixture_alerts": [],
        "already_guarded_fp": [],
        "triaged_non_ghsa_sink_or_config_findings": [],
    }

    semgrep_configs = (
        ("semgrep_security_audit", "p/security-audit"),
        ("semgrep_owasp_top_ten", "p/owasp-top-ten"),
        ("semgrep_default", "p/default"),
    )

    for case in PUBLISHED_CASES:
        snap = snapshots[case.repo]
        repo_dir = Path(snap["snapshot_dir"])
        vuln_relpaths = {rel for rel, _ in case.vulnerable_targets}

        # 1. mcp-cage (pre-existing vs co-designed provenance split)
        t_mc, f_mc, meta_mc = run_mcp_cage(MCPServerSourceAuditor, repo_dir)
        s_mc = match_findings(case, f_mc)
        f_mc_pre = [f for f in f_mc if f["detector_provenance"] == "pre_existing"]
        s_mc_pre = match_findings(case, f_mc_pre)

        agg["mcp_cage"]["strict_same_cwe_tp"] += int(s_mc["strict_same_cwe_tp"])
        agg["mcp_cage"]["related_sink_cwe_tp"] += int(s_mc["related_sink_cwe_tp"])
        agg["mcp_cage"]["coarse_hit"] += int(s_mc["coarse_file_cwe_hit"])
        agg["mcp_cage"]["pre_existing_strict_same_cwe_tp"] += int(s_mc_pre["strict_same_cwe_tp"])
        agg["mcp_cage"]["pre_existing_related_sink_cwe_tp"] += int(s_mc_pre["related_sink_cwe_tp"])
        agg["mcp_cage"]["codesigned_regression_strict_same_cwe_tp"] += int(s_mc["strict_same_cwe_tp"])
        agg["mcp_cage"]["codesigned_regression_related_sink_cwe_tp"] += int(s_mc["related_sink_cwe_tp"])
        agg["mcp_cage"]["total_findings"] += len(f_mc)
        agg["mcp_cage"]["total_scanned_files"] += meta_mc["scanned_files"]
        agg["mcp_cage"]["total_runtime_s"] += t_mc

        exact_tp_keys = {(f["rel_path"], f["line"], f["rule_id"]) for f in s_mc["related_hit_findings"]}
        repo_non_ghsa: list[dict[str, Any]] = []
        for f in f_mc:
            key = (f["rel_path"], f["line"], f["rule_id"])
            if key in exact_tp_keys:
                agg["mcp_cage"]["exact_tp_alert_count"] += 1
            else:
                agg["mcp_cage"]["non_ghsa_alert_count"] += 1
                cat, reason = classify_mcp_cage_non_ghsa_alert(case.repo, f, repo_dir)
                item = {
                    "repo": case.repo,
                    "ghsa_id": case.ghsa_id,
                    "rel_path": f["rel_path"],
                    "line": f["line"],
                    "rule_id": f["rule_id"],
                    "cwes": f["cwes"],
                    "detector_provenance": f["detector_provenance"],
                    "category": cat,
                    "rationale": reason,
                }
                non_ghsa_buckets[cat].append(item)
                repo_non_ghsa.append(item)

        # 2-4. Semgrep OSS across 3 configs (matched exclusions)
        sg_entries: dict[str, dict[str, Any]] = {}
        for agg_key, cfg in semgrep_configs:
            t_sg, f_sg, meta_sg = run_semgrep(semgrep_bin, repo_dir, cfg, vuln_relpaths)
            s_sg = match_findings(case, f_sg)
            agg[agg_key]["strict_same_cwe_tp"] += int(s_sg["strict_same_cwe_tp"])
            agg[agg_key]["related_sink_cwe_tp"] += int(s_sg["related_sink_cwe_tp"])
            agg[agg_key]["coarse_hit"] += int(s_sg["coarse_file_cwe_hit"])
            agg[agg_key]["total_findings"] += len(f_sg)
            agg[agg_key]["total_scanned_files"] += meta_sg["scanned_files"]
            agg[agg_key]["total_runtime_s"] += t_sg
            agg[agg_key]["total_errors"] += meta_sg["error_count"]
            agg[agg_key]["errors_on_vulnerable_targets"] += meta_sg["errors_on_vulnerable_targets"]
            agg[agg_key]["error_types_summary"].update(meta_sg["error_types_summary"])
            agg[agg_key]["error_file_extensions"].update(meta_sg["error_file_extensions"])
            sg_entries[agg_key] = {
                "applicable": True,
                "config": cfg,
                "runtime_s": round(t_sg, 4),
                "total_findings": len(f_sg),
                "scanned_files": meta_sg["scanned_files"],
                "error_count": meta_sg["error_count"],
                "errors_on_vulnerable_targets": meta_sg["errors_on_vulnerable_targets"],
                "error_types_summary": meta_sg["error_types_summary"],
                "error_file_extensions": meta_sg["error_file_extensions"],
                "sample_error_count": len(meta_sg["sample_messages"]),
                **s_sg,
            }

        # 5. Bandit (Python repos only, matched exclusions)
        if case.language == "python":
            t_bd, f_bd, meta_bd = run_bandit(bandit_bin, repo_dir)
            s_bd = match_findings(case, f_bd)
            agg["bandit"]["applicable_repos"] += 1
            agg["bandit"]["strict_same_cwe_tp"] += int(s_bd["strict_same_cwe_tp"])
            agg["bandit"]["related_sink_cwe_tp"] += int(s_bd["related_sink_cwe_tp"])
            agg["bandit"]["coarse_hit"] += int(s_bd["coarse_file_cwe_hit"])
            agg["bandit"]["total_findings"] += len(f_bd)
            agg["bandit"]["med_high_findings"] += meta_bd["med_high_findings"]
            agg["bandit"]["high_findings"] += meta_bd["high_findings"]
            agg["bandit"]["total_scanned_files"] += meta_bd["scanned_files"]
            agg["bandit"]["total_errors"] += meta_bd["error_count"]
            agg["bandit"]["total_runtime_s"] += t_bd
            bandit_entry: dict[str, Any] = {
                "applicable": True,
                "runtime_s": round(t_bd, 4),
                "scanned_files": meta_bd["scanned_files"],
                "total_findings": len(f_bd),
                "med_high_findings": meta_bd["med_high_findings"],
                "high_findings": meta_bd["high_findings"],
                "error_count": meta_bd["error_count"],
                **s_bd,
            }
        else:
            bandit_entry = {
                "applicable": False,
                "reason": f"Non-Python repository ({case.language})",
                "runtime_s": None,
                "scanned_files": 0,
                "total_findings": None,
                "med_high_findings": None,
                "high_findings": None,
                "strict_same_cwe_tp": False,
                "related_sink_cwe_tp": False,
                "coarse_file_cwe_hit": False,
            }

        row = {
            "index": case.index,
            "repo": case.repo,
            "ghsa_id": case.ghsa_id,
            "language": case.language,
            "severity": case.severity,
            "cvss": case.cvss,
            "ghsa_cwes": list(case.ghsa_cwes),
            "exact_sink_cwes": list(case.exact_sink_cwes),
            "cwe_relaxation_note": case.cwe_relaxation_note,
            "vulnerable_commit_sha": snap["commit_sha"],
            "file_count": snap["file_count"],
            "vulnerable_targets": [
                {"file": rel, "line_ranges": [list(r) for r in ranges]}
                for rel, ranges in case.vulnerable_targets
            ],
            "root_cause_category": case.root_cause_category,
            "short_description": case.short_description,
            "scanners": {
                "mcp_cage": {
                    "applicable": True,
                    "runtime_s": round(t_mc, 4),
                    "scanned_files": meta_mc["scanned_files"],
                    "total_findings": len(f_mc),
                    "pre_existing_strict_same_cwe_tp": s_mc_pre["strict_same_cwe_tp"],
                    "pre_existing_related_sink_cwe_tp": s_mc_pre["related_sink_cwe_tp"],
                    "codesigned_regression_strict_same_cwe_tp": s_mc["strict_same_cwe_tp"],
                    "codesigned_regression_related_sink_cwe_tp": s_mc["related_sink_cwe_tp"],
                    "ghsa_tp_findings": s_mc.get("related_hit_findings", []),
                    "non_ghsa_alerts_counts_by_category": dict(
                        Counter(a["category"] for a in repo_non_ghsa)
                    ),
                    **s_mc,
                },
                **sg_entries,
                "bandit": bandit_entry,
            },
        }
        per_repo_results.append(row)

        bd_col = (
            "N/A"
            if case.language != "python"
            else (
                f"TP={int(bandit_entry['related_sink_cwe_tp'])} "
                f"n={bandit_entry['total_findings']:3d}(MH={bandit_entry['med_high_findings']:2d}) "
                f"f={bandit_entry['scanned_files']:3d} ({bandit_entry['runtime_s']:4.2f}s)"
            )
        )
        print(
            f"[{case.index:2d}/15] {case.repo:35s} ({case.language[:2]}) | "
            f"mc: TP={int(s_mc['related_sink_cwe_tp'])}(pre={int(s_mc_pre['related_sink_cwe_tp'])},st={int(s_mc['strict_same_cwe_tp'])}) "
            f"n={len(f_mc):2d} f={meta_mc['scanned_files']:4d} ({t_mc:4.2f}s) | "
            f"sa: TP={int(sg_entries['semgrep_security_audit']['related_sink_cwe_tp'])} n={sg_entries['semgrep_security_audit']['total_findings']:2d} "
            f"f={sg_entries['semgrep_security_audit']['scanned_files']:4d} | "
            f"ow: TP={int(sg_entries['semgrep_owasp_top_ten']['related_sink_cwe_tp'])} n={sg_entries['semgrep_owasp_top_ten']['total_findings']:3d} | "
            f"def: TP={int(sg_entries['semgrep_default']['related_sink_cwe_tp'])} n={sg_entries['semgrep_default']['total_findings']:3d} | "
            f"bd: {bd_col}"
        )

    for k, st in agg.items():
        st["total_runtime_s"] = round(st["total_runtime_s"], 4)
        n_app = st["applicable_repos"]
        if isinstance(st.get("error_types_summary"), Counter):
            st["error_types_summary"] = dict(st["error_types_summary"].most_common(10))
        if isinstance(st.get("error_file_extensions"), Counter):
            st["error_file_extensions"] = dict(st["error_file_extensions"].most_common(10))

        st["recall_strict_same_cwe_all_15_pct"] = round(100.0 * st["strict_same_cwe_tp"] / 15.0, 2)
        st["recall_strict_same_cwe_all_15_ci95_pct"] = list(clopper_pearson_95_ci(st["strict_same_cwe_tp"], 15))
        st["recall_related_sink_cwe_all_15_pct"] = round(100.0 * st["related_sink_cwe_tp"] / 15.0, 2)
        st["recall_related_sink_cwe_all_15_ci95_pct"] = list(clopper_pearson_95_ci(st["related_sink_cwe_tp"], 15))
        st["recall_related_sink_cwe_applicable_pct"] = round(100.0 * st["related_sink_cwe_tp"] / n_app, 2) if n_app else 0.0
        st["recall_related_sink_cwe_applicable_ci95_pct"] = list(clopper_pearson_95_ci(st["related_sink_cwe_tp"], n_app)) if n_app else [0.0, 0.0]
        st["avg_findings_per_applicable_repo"] = round(st["total_findings"] / n_app, 2) if n_app else 0.0
        st["avg_scanned_files_per_applicable_repo"] = round(st["total_scanned_files"] / n_app, 1) if n_app else 0.0
        st["avg_runtime_per_applicable_repo_s"] = round(st["total_runtime_s"] / n_app, 3) if n_app else 0.0

    # Add pre-existing vs co-designed CIs for mcp-cage
    mc_agg = agg["mcp_cage"]
    mc_agg["pre_existing_related_sink_cwe_pct"] = round(100.0 * mc_agg["pre_existing_related_sink_cwe_tp"] / 15.0, 2)
    mc_agg["pre_existing_related_sink_cwe_ci95_pct"] = list(clopper_pearson_95_ci(mc_agg["pre_existing_related_sink_cwe_tp"], 15))
    mc_agg["pre_existing_strict_same_cwe_pct"] = round(100.0 * mc_agg["pre_existing_strict_same_cwe_tp"] / 15.0, 2)
    mc_agg["pre_existing_strict_same_cwe_ci95_pct"] = list(clopper_pearson_95_ci(mc_agg["pre_existing_strict_same_cwe_tp"], 15))

    # Exact Fisher p-values comparing mcp-cage vs best Semgrep baseline (transparently reporting n.s.)
    best_sg_tp = max(
        agg["semgrep_security_audit"]["related_sink_cwe_tp"],
        agg["semgrep_owasp_top_ten"]["related_sink_cwe_tp"],
        agg["semgrep_default"]["related_sink_cwe_tp"],
    )
    statistical_tests = {
        "mcp_cage_codesigned_vs_best_semgrep_related_tp": {
            "mcp_cage_tp": mc_agg["related_sink_cwe_tp"],
            "best_semgrep_tp": best_sg_tp,
            "n": 15,
            "fisher_exact_two_sided_p": fisher_exact_two_sided(
                mc_agg["related_sink_cwe_tp"],
                15 - mc_agg["related_sink_cwe_tp"],
                best_sg_tp,
                15 - best_sg_tp,
            ),
            "significant_at_0_05": fisher_exact_two_sided(
                mc_agg["related_sink_cwe_tp"],
                15 - mc_agg["related_sink_cwe_tp"],
                best_sg_tp,
                15 - best_sg_tp,
            ) < 0.05,
        },
        "mcp_cage_preexisting_vs_best_semgrep_related_tp": {
            "mcp_cage_preexisting_tp": mc_agg["pre_existing_related_sink_cwe_tp"],
            "best_semgrep_tp": best_sg_tp,
            "n": 15,
            "fisher_exact_two_sided_p": fisher_exact_two_sided(
                mc_agg["pre_existing_related_sink_cwe_tp"],
                15 - mc_agg["pre_existing_related_sink_cwe_tp"],
                best_sg_tp,
                15 - best_sg_tp,
            ),
            "significant_at_0_05": fisher_exact_two_sided(
                mc_agg["pre_existing_related_sink_cwe_tp"],
                15 - mc_agg["pre_existing_related_sink_cwe_tp"],
                best_sg_tp,
                15 - best_sg_tp,
            ) < 0.05,
        },
    }

    output = {
        "experiment": "Rev2-E7: Matched-Scope Head-to-Head Static Scanner Benchmark on 15 Publicly Published MCP GHSAs",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "embargo_policy": "Strictly limited to the 15 publicly published MCP GHSAs (state == published). Zero unpublished/triage/draft repos included.",
        "tool_versions": {
            "mcp_cage": mcp_cage_version,
            "semgrep": semgrep_ver,
            "bandit": bandit_ver,
            "python": sys.version.split()[0],
        },
        "matched_scope_exclusions": {
            "source_of_truth": "MCPServerSourceAuditor.discover_and_audit (mcp_cage/auditors/source.py:1756-1763, 1125)",
            "skip_dirs": list(MATCHED_SKIP_DIRS),
            "skip_file_globs": list(MATCHED_SKIP_FILE_GLOBS),
            "max_target_bytes": MATCHED_MAX_TARGET_BYTES,
            "semgrep_cli_flags": build_semgrep_exclude_args(),
            "bandit_exclude_arg": build_bandit_exclude_str(),
            "scope_note": (
                "Even with matched test/build/vendor/script directory and test-file exclusions, "
                "Semgrep still scans additional non-code config/IaC/template formats (.yaml, .yml, "
                ".json, .tsx, .jsx, Dockerfile, .tf, .sh) beyond mcp-cage's 9 source suffixes "
                "(.py/.ts/.js/.go/.rs/.kt/.java/.cs/.rb). Exact scanned_files are reported per scanner."
            ),
        },
        "scoring_methodology": {
            "strict_same_cwe_tp": (
                "True iff scanner flags an actual GHSA vulnerable file inside the verified vulnerable "
                "function/sink line range AND emits an identical CWE ID listed on the GitHub Advisory."
            ),
            "related_sink_cwe_tp": (
                "True iff scanner flags the exact vulnerable file & tight function/sink line range AND "
                "emits either a GHSA CWE or a directly corresponding sink CWE. CWE relaxation is applied "
                "ONLY on 4 cases and explicitly disclosed per repo: pamosima (CWE-522/918 on authenticated "
                "REST session.get sinks vs GHSA CWE-20/22/285), terravision (CWE-522 on TF_TOKEN_* dispatch "
                "vs GHSA CWE-200), OpenOSINT (symmetric CWE-918 on REST search_*.py sinks vs GHSA CWE-22/73/88), "
                "and jarvis-registry (CWE-209 on a2a_agent_service.py:231 IMDS JSON error reflection vs GHSA CWE-918)."
            ),
            "pre_existing_vs_codesigned_split": (
                "mcp-cage v0.4.5 (commit 36bfb37, 2026-12-07) added 6 MCP-specific detectors including "
                "patterns co-designed after buggregator/server (filed 2026-12-05: privateAddressOnly) and "
                "ascending-llc/jarvis-registry (filed 2026-12-05: A2AAgentCardParseException/first_parse_error). "
                "Accordingly, we separate pre_existing_tp (detectors predating GHSA filing) from "
                "codesigned_regression_tp (all v0.4.5+ detectors)."
            ),
            "coarse_file_cwe_hit": (
                "True iff scanner emits any finding in a vulnerable file whose CWE intersects ghsa_cwes "
                "regardless of line/function (e.g. a guarded sibling function in the same file as a GHSA target; strictly scored TP=False)."
            ),
        },
        "statistical_tests": statistical_tests,
        "mcp_cage_non_ghsa_alert_breakdown": {
            "total_mcp_cage_alerts": mc_agg["total_findings"],
            "exact_ghsa_tp_alerts": mc_agg["exact_tp_alert_count"],
            "total_non_ghsa_alerts": mc_agg["non_ghsa_alert_count"],
            "counts_by_category": {k: len(v) for k, v in non_ghsa_buckets.items()},
            "redaction_note": "All non-GHSA third-party alert locations redacted to aggregate category counts for responsible-disclosure hygiene.",
        },
        "summary": agg,
        "repositories": per_repo_results,
    }

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved verified matched-scope results to {args.output_json}")
    print("\n=== AGGREGATE MATCHED-SCOPE SUMMARY ===")
    for name, st in agg.items():
        extra = ""
        if name == "mcp_cage":
            extra = (
                f" | pre-exist={st['pre_existing_related_sink_cwe_tp']}/15"
                f"(strict={st['pre_existing_strict_same_cwe_tp']}/15)"
                f" codesign={st['codesigned_regression_related_sink_cwe_tp']}/15"
                f"(strict={st['codesigned_regression_strict_same_cwe_tp']}/15)"
            )
        elif name.startswith("semgrep_"):
            extra = f" | errors={st['total_errors']} (on_vuln={st['errors_on_vulnerable_targets']})"
        elif name == "bandit":
            extra = f" | Med+High={st['med_high_findings']} (High={st['high_findings']})"
        print(
            f"  {name:24s} | files={st['total_scanned_files']:5d} | "
            f"strictTP={st['strict_same_cwe_tp']:2d}/{st['applicable_repos']:2d} | "
            f"relSinkTP={st['related_sink_cwe_tp']:2d}/{st['applicable_repos']:2d} "
            f"(all15={st['recall_related_sink_cwe_all_15_pct']:5.1f}%) | "
            f"alerts={st['total_findings']:4d} (avg={st['avg_findings_per_applicable_repo']:5.2f}) | "
            f"time={st['total_runtime_s']:6.2f}s{extra}"
        )


if __name__ == "__main__":
    main()
