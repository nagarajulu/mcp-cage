"""
`mcp_cage.vault` — P2 Slot-Stratified Vault (`BidirectionalSecretScrubber`),
Destination-Bound FPE Vault (`DestinationBoundFPEVault`, WIRE-DIFC Theorem 2),
Wire Payload Sanitizer (`WirePayloadSanitizer`), Generated Code Security Shield
(`GeneratedCodeSecurityShield`), and Information-Theoretic Covert Channel Detectors.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import sqlite3
import threading
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any, Mapping

from mcp_cage._primitives import (
    AUTHORITY_LEXICON,
    BASE64_EXFIL_LABEL_RE,
    CANONICAL_UUID_RE,
    ENGLISH_BIGRAMS,
    HEX_EXFIL_LABEL_RE,
    INJECTION_MARKERS,
    Integrity,
    SENSITIVE_BAIT_LEXICON,
    _PooledSQLiteConn,
    _enforce_secure_posix_perms,
    _harden_sqlite_sidecar_perms,
    _stat_inode_key,
    bigram_transition_plausibility,
    is_covert_exfil_identifier,
    iterative_fixed_point_unquote,
    shannon_entropy,
)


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


class DestinationBoundFPEVault:
    """
    Mints format-compliant, salted synthetic tokens T(s_i) before secrets enter the LLM
    context window (exposing zero secret-body characters; only known public vendor
    prefixes are retained) and enforces destination-bound capability ACLs on outbound
    re-hydration.
    """

    # Strictly public, non-secret vendor/token-type prefixes (longest first).
    # Never slice arbitrary characters from secret body bytes.
    _PUBLIC_VENDOR_PREFIXES: Tuple[str, ...] = (
        "sk-ant-api03-",
        "github_pat_",
        "sk-proj-",
        "sk-ant-",
        "Bearer ",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "pypi-",
        "AKIA",
        "ASIA",
        "AIza",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "npm_",
        "sk-",
        "hf_",
    )

    def __init__(self, vault_key: bytes | None = None) -> None:
        self._key = vault_key or os.urandom(32)
        self._raw_to_meta: Dict[str, Tuple[str, str]] = {}  # raw_secret -> (synth_token, auth_server)
        self._synth_to_meta: Dict[str, Tuple[str, str]] = {}  # synth_token -> (raw_secret, auth_server)

    @classmethod
    def _extract_public_prefix(cls, raw_secret: str) -> str:
        """Return only a recognized public token-type prefix, or empty string (0 secret bytes)."""
        for pref in cls._PUBLIC_VENDOR_PREFIXES:
            if raw_secret.startswith(pref):
                return pref
        return ""

    def mint_token(self, raw_secret: str, authorized_server: str) -> str:
        if raw_secret in self._raw_to_meta:
            return self._raw_to_meta[raw_secret][0]
        prefix = self._extract_public_prefix(raw_secret)
        salt = os.urandom(8)
        digest = hmac.new(self._key, salt + b":" + raw_secret.encode("utf-8"), hashlib.sha256).hexdigest()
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
                        cleaned, INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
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
                                k_clean, INJECTION_MARKERS, "[STRIPPED_BY_MCP_CAGE]"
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

    @staticmethod
    def extract_code_shield_contents(arguments: Mapping[str, Any]) -> list[str]:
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

__all__ = [
    "AUTHORITY_LEXICON",
    "BASE64_EXFIL_LABEL_RE",
    "BidirectionalSecretScrubber",
    "CANONICAL_UUID_RE",
    "DestinationBoundFPEVault",
    "ENGLISH_BIGRAMS",
    "GeneratedCodeSecurityShield",
    "HEX_EXFIL_LABEL_RE",
    "SENSITIVE_BAIT_LEXICON",
    "WirePayloadSanitizer",
    "bigram_transition_plausibility",
    "is_covert_exfil_identifier",
    "shannon_entropy",
]
