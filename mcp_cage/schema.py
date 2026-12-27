"""
`mcp_cage.schema` — P4 4-Slot Schema Canonicalizer (`WireDIFCCanonicalizer`),
Cryptographic Tool-Schema Pinning (`SchemaLockVerifier`), and Static Toxic-Flow
Graph Analyzer (`ToxicFlowGraphAnalyzer` / `mcp-sploit`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from mcp_cage._primitives import (
    AUTHORITY_LEXICON,
    Confidentiality,
    INJECTION_MARKERS,
    Integrity,
    SENSITIVE_BAIT_LEXICON,
    ToolRole,
    ToolSecurityProfile,
    _enforce_secure_posix_perms,
)
from mcp_cage.guards import (
    LOCAL_DIR_ONLY_KEYS,
    StandardArgGuards,
    make_ssrf_and_dns_guard,
)
from mcp_cage.lattice import (
    filesystem_read_taint_resolver,
    github_issue_taint_resolver,
)
from mcp_cage.vault import WirePayloadSanitizer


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


class SchemaLockVerifier:
    """
    Pins sanitized MCP tool definitions in `mcp-lock.json`, strips structural prompt-injection
    patterns (`<IMPORTANT>`, HTML comments, hidden file-inclusion directives), neutralizes Day-0
    authority-inflated/misbinding descriptions via `WireDIFCCanonicalizer.canonicalize_tool_4slot`,
    and detects cross-server tool shadowing (`MCPTox` / Invariant Labs attack) plus raw/metadata rug-pulls.
    """

    INJECTION_MARKERS = INJECTION_MARKERS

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

__all__ = [
    "DEFAULT_AUDIT_CATALOG",
    "SchemaLockVerifier",
    "ToxicFlowFinding",
    "ToxicFlowGraphAnalyzer",
    "WireDIFCCanonicalizer",
]
