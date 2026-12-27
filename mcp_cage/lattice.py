"""
`mcp_cage.lattice` — P1 Dual-Axis Taint Lattice & Atomic SQLite WAL State Machine
(`SessionTaintStateMachine`, WIRE-DIFC Theorem 1), P4 Cross-Session Line-Span Provenance
(`PersistentLineSpanProvenance`), P3 Causal Progress Governor (`CausalStateProgressGovernor`),
and Dynamic Source Taint Resolvers.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from mcp_cage._primitives import (
    Confidentiality,
    DeclassificationAction,
    EnforcementMode,
    GateDecisionType,
    GateEvaluation,
    INJECTION_MARKERS,
    Integrity,
    SourceTaintResolver,
    StateTuple,
    ToolRole,
    ToolSecurityProfile,
    UNTRUSTED_ENTITY_EMAIL_RE,
    UNTRUSTED_ENTITY_URL_RE,
    _PooledSQLiteConn,
    _enforce_secure_posix_perms,
    _harden_sqlite_sidecar_perms,
    _stat_inode_key,
    bigram_transition_plausibility,
    extract_untrusted_sink_entities,
    iterative_fixed_point_unquote,
    shannon_entropy,
)
from mcp_cage.guards import (
    DNS_CMD_HOST_RE,
    StandardArgGuards,
    URL_IN_TEXT_RE,
    make_ssrf_and_dns_guard,
)


SENSITIVE_FILE_PATTERNS = re.compile(
    r"(?i)(^|/)\.env($|\.)|(^|/)\.mcp-cage(/|$)|id_rsa|id_ed25519|\.pem$|\.key$|credentials|secrets?\.ya?ml|secrets?\.json|\.aws/|\.npmrc|\.pypirc|\.netrc|\.ssh/"
)
PUBLIC_DOC_PATTERNS = re.compile(r"(?i)(^|/)(readme|license|changelog|contributing)(\.[a-z0-9]+)?$")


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
    if response_text and INJECTION_MARKERS.search(response_text):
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

__all__ = [
    "CausalStateProgressGovernor",
    "Confidentiality",
    "DeclassificationAction",
    "EnforcementMode",
    "GateDecisionType",
    "GateEvaluation",
    "Integrity",
    "PUBLIC_DOC_PATTERNS",
    "PersistentLineSpanProvenance",
    "SENSITIVE_FILE_PATTERNS",
    "SessionTaintStateMachine",
    "SourceTaintResolver",
    "StateTuple",
    "ToolRole",
    "ToolSecurityProfile",
    "UNTRUSTED_ENTITY_EMAIL_RE",
    "UNTRUSTED_ENTITY_URL_RE",
    "extract_untrusted_sink_entities",
    "filesystem_read_taint_resolver",
    "github_issue_taint_resolver",
]
