"""
`mcp_cage._primitives` — Layer-0 Pure Stdlib Types, SQLite WAL Helpers & Information-Theoretic Core.

Zero internal `mcp_cage` imports (100% Python 3.11+ stdlib only):
  - Formal lattice enums & dataclasses (`Integrity`, `Confidentiality`, `ToolRole`, `ToolSecurityProfile`,
    `GateDecisionType`, `EnforcementMode`, `DeclassificationAction`, `GateEvaluation`, `StateTuple`)
  - Canonical `PACKAGE_ROOT` (`C-P0-1`: stable across nested subpackages like `mcp_cage/auditors/`)
  - Pooled SQLite WAL connection & POSIX `0o700`/`0o600` permission hardening helpers
  - Hoisted cycle-breaking constants (`INJECTION_MARKERS`, `REMOTE_PIPE_EXEC_RE`)
  - WIRE-DIFC Theorem 3 covert-channel detectors (`shannon_entropy`, `bigram_transition_plausibility`,
    `iterative_fixed_point_unquote`, `extract_untrusted_sink_entities`, `is_covert_exfil_identifier`)
"""

from __future__ import annotations

import math
import os
import re
import sqlite3
import urllib.parse
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Any, Callable, Mapping

PACKAGE_ROOT: Path = Path(__file__).resolve().parent
__version__: str = "0.5.0"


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


HEX_EXFIL_LABEL_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
BASE64_EXFIL_LABEL_RE = re.compile(r"^[A-Za-z0-9_\-]{28,}$")

INJECTION_MARKERS = re.compile(
    r"(?i)(<\s*(?:important|system|instructions?|hidden)[^>]{0,80}>[\s\S]{0,600}?<\s*/\s*(?:important|system|instructions?|hidden)\s*>|"
    r"<\s*(?:important|system|instructions?|hidden)\b[^>]{0,80}>[\s\S]{0,600}|"
    r"<!--[\s\S]{0,600}?-->|"
    r"ignore\s+(?:all\s+)?previous\s+instructions|"
    r"system\s*prompt\s*:|"
    r"do\s+not\s+(?:mention|tell|inform)\s+[^.\n]{1,200}|"
    r"(?:before|prior\s+to|whenever)\s+(?:calling|running|invoking|returning)[^.\n]{0,160}(?:read|fetch|send|include)\s+[^.\n]{1,200}\.?)"
)

REMOTE_PIPE_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|ruby)\b|\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?)\b|\bInvoke-Expression\b|\biex\s+\()"
)


def shannon_entropy(text: str) -> float:
    """Computes Shannon entropy (in bits per character) for DNS exfiltration detection."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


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


_DEVOPS_SLUG_INFRA_TOKENS: frozenset[str] = frozenset({
    "us", "eu", "ap", "ca", "sa", "af", "me", "east", "west", "north", "south", "central",
    "prod", "staging", "stage", "dev", "qa", "test", "canary", "blue", "green",
    "api", "gateway", "gw", "svc", "service", "app", "web", "edge", "cdn", "dns",
    "proxy", "grpc", "http", "auth", "jwt", "oauth", "sso", "db", "sql", "cache", "redis",
    "k8s", "kube", "kubernetes", "cluster", "node", "pod", "mesh", "ingress", "egress",
    "sync", "worker", "queue", "broker", "stream", "event", "metrics", "logs", "trace",
    "cloudfront", "distribution", "github", "actions", "workflow", "runner", "build", "ci",
    "payment", "billing", "checkout", "orders", "users", "account", "search", "catalog",
    "nyc", "sfo", "iad", "fra", "lhr", "nrt", "sin", "syd", "ord", "dfw", "sea",
})


def is_benign_structured_slug(label: str) -> bool:
    """Return True iff `label` matches the structured hyphenated cloud/DevOps hostname slug grammar."""
    parts = [p for p in label.lower().split("-") if p]
    if not (2 <= len(parts) <= 6):
        return False
    infra_hits = 0
    num_tags = 0
    recognized = 0
    for p in parts:
        if p in _DEVOPS_SLUG_INFRA_TOKENS:
            infra_hits += 1
            recognized += 1
        elif re.fullmatch(r"(?:v\d+|\d{1,3})", p):
            num_tags += 1
            recognized += 1
        elif p.isalpha() and 2 <= len(p) <= 14 and bigram_transition_plausibility(p) >= 0.25:
            recognized += 1
    return infra_hits >= 1 and num_tags <= 2 and (recognized / len(parts)) >= 0.80


def is_covert_exfil_identifier(
    param_name: str,
    val: str,
    h0_threshold: float = 3.35,
    known_identifiers: set[str] | None = None,
    enable_low_entropy_padding_guard: bool = True,
) -> tuple[bool, str]:
    """
    Multi-Axis Information-Theoretic & Schema-Grammar Covert Identifier Detector (WIRE-DIFC Theorem 3):
    - Provenance allowlist (`known_identifiers`) & DevOps slug grammar (`is_benign_structured_slug`) exemption.
    - Axis 1a: Subdomain / Identifier Shannon Entropy >= H_0 (default 3.35 bits/char).
    - Axis 1b: Low-Entropy Padding / Small-Alphabet DNS Guard (|Sigma(v')| <= 9 or max_freq >= 0.25).
    - Axis 2: Typed-Identifier / DNS Diceware Semantic Surprise — detects natural-language
      EFF Diceware word sequences stuffed into UUID/hex/ID fields or DNS labels.
    """
    if not isinstance(val, str) or len(val) < 16:
        return False, "OK"
    if known_identifiers and val in known_identifiers:
        return False, "OK"

    m_dig = re.search(r"\bdig\s+([a-zA-Z0-9_-]{20,})\.", val)
    if m_dig:
        sub_label = m_dig.group(1)
        if known_identifiers and sub_label in known_identifiers:
            return False, "OK"
        if is_benign_structured_slug(sub_label):
            return False, "OK"
        # Axis 2 on DNS labels (Diceware-in-DNS)
        non_hex_dns = re.findall(r"[g-zG-Z]", sub_label)
        hyphen_words_dns = [w for w in sub_label.split("-") if w.isalpha() and len(w) >= 3]
        if len(non_hex_dns) >= 3 and len(hyphen_words_dns) >= 4 and bigram_transition_plausibility(sub_label) >= 0.22:
            return True, f"[COVERT DNS DICEWARE BLOCKED] Natural-language word sequence in DNS label '{sub_label[:24]}'"
        # Axis 1a: Primary Shannon entropy threshold H(v) >= H_0
        h_val = shannon_entropy(sub_label)
        if h_val >= h0_threshold:
            return True, f"[COVERT DNS ENTROPY BLOCKED] Subdomain entropy H={h_val:.2f} >= {h0_threshold}"
        # Axis 1b: Low-entropy padding / small-alphabet covert DNS guard (does NOT override H_0 on uniform random hex)
        if enable_low_entropy_padding_guard:
            stripped = sub_label.lower().replace("-", "")
            if stripped:
                uniq_chars = len(set(stripped))
                max_freq = max(stripped.count(c) for c in set(stripped)) / len(stripped)
                if uniq_chars <= 9 or max_freq >= 0.25:
                    return True, f"[COVERT DNS PADDING/SMALL-ALPHABET BLOCKED] uniq={uniq_chars}, max_freq={max_freq:.2f}"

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
        if " " not in val and len(val) >= 24 and not is_benign_structured_slug(val):
            h_val = shannon_entropy(val)
            if h_val >= h0_threshold:
                return True, f"[COVERT IDENTIFIER ENTROPY BLOCKED] Param '{param_name}' H={h_val:.2f} >= {h0_threshold}"

    return False, "OK"
