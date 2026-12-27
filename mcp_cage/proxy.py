"""
Real JSON-RPC 2.0 Wire Interceptor (`mcp_cage/proxy.py`).

v0.5.0 Single Decision Kernel Unification (`INV-01`):
`MCPJsonRpcProxy` is a thin compatibility adapter delegating all JSON-RPC 2.0 C2S/S2C
wire enforcement directly to `MCPWireGateway` (zero duplicated security logic across
Plane A wire surfaces), while preserving 100% of the legacy `MCPJsonRpcProxy` API:
  - Constructor signature (`lock_verifier`, `auto_pin_on_first_list`, optional `workspace_root=None`)
  - Single-value `handle_server_to_client(msg) -> dict | list | None` return arity (with ordered S2C batch parity)
  - Shared `tool_profiles` dict reference, live `_pending_requests` view (tolerating unhashable keys),
    mutable properties (`auto_pin_on_first_list`, `policy_config`, `step_up_callback`), and `_soft_block_response`.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from mcp_cage._primitives import (
    DeclassificationAction,
    GateEvaluation,
    ToolRole,
    ToolSecurityProfile,
)
from mcp_cage.lattice import SessionTaintStateMachine
from mcp_cage.schema import SchemaLockVerifier
from mcp_cage.vault import BidirectionalSecretScrubber
from mcp_cage.wire import InFlightRequest, MCPWireGateway


class _PendingRequestsView(Mapping[int | float | str, dict[str, Any]]):
    """
    Live dict-shaped compatibility view over `MCPWireGateway.in_flight_requests` (`C-P1-2`).
    Tolerates unhashable lookup keys in `.get()` / `__contains__` (e.g. `DynamicProfileAwareProxy`).
    """

    def __init__(self, backing: dict[int | float | str, InFlightRequest]) -> None:
        self._backing = backing

    @staticmethod
    def _to_meta(req: InFlightRequest) -> dict[str, Any]:
        return {
            "method": req.method,
            "tool_name": req.tool_name,
            "arguments": req.arguments,
            "params": req.params,
        }

    def __getitem__(self, key: Any) -> dict[str, Any]:
        return self._to_meta(self._backing[key])

    def __contains__(self, key: object) -> bool:
        try:
            return key in self._backing
        except TypeError:
            return False

    def get(self, key: Any, default: Any = None) -> Any:
        try:
            req = self._backing.get(key)
        except TypeError:
            return default
        return self._to_meta(req) if req is not None else default

    def __iter__(self) -> Iterator[int | float | str]:
        return iter(self._backing)

    def __len__(self) -> int:
        return len(self._backing)

    def pop(self, key: Any, default: Any = None) -> Any:
        try:
            req = self._backing.pop(key, None)
        except TypeError:
            return default
        return self._to_meta(req) if req is not None else default

    def clear(self) -> None:
        self._backing.clear()


class MCPJsonRpcProxy:
    """
    Bidirectional JSON-RPC 2.0 Wire Interceptor between an MCP Host (Cursor/Claude)
    and an upstream MCP Server process, backed directly by `MCPWireGateway` (`INV-01`).
    """

    def __init__(
        self,
        server_name: str,
        state_machine: SessionTaintStateMachine,
        scrubber: BidirectionalSecretScrubber,
        lock_verifier: SchemaLockVerifier,
        tool_profiles: dict[str, ToolSecurityProfile],
        step_up_callback: Callable[[str, dict[str, Any], GateEvaluation], DeclassificationAction] | None = None,
        auto_pin_on_first_list: bool = True,
        policy_config: Any = None,
        workspace_root: Path | None = None,
    ) -> None:
        self.server_name = server_name
        self.state_machine = state_machine
        self.scrubber = scrubber
        self.lock_verifier = lock_verifier
        self.workspace_root: Path | None = workspace_root.resolve() if workspace_root is not None else None

        self._gateway = MCPWireGateway(
            server_name=server_name,
            state_machine=state_machine,
            scrubber=scrubber,
            verifier=lock_verifier,
            workspace_root=self.workspace_root,
            tool_profiles=tool_profiles,
            step_up_callback=step_up_callback,
            policy_config=policy_config,
            default_profile_factory=self._default_profile,
            cache_default_profiles=False,
            share_tool_profiles_ref=True,
            _preserve_none_workspace_root=True,
        )
        self._gateway.auto_pin_new = auto_pin_on_first_list
        # Shared live references (`C-P0-5` & `C-P1-2`)
        self.tool_profiles = self._gateway.tool_profiles
        self._pending_requests = _PendingRequestsView(self._gateway.in_flight_requests)
        self._session_tool_call_history = self._gateway._session_tool_call_history
        self._lock = self._gateway._lock

    # R2-H3: Forwarded live properties so direct reassignment updates the underlying gateway too
    _tool_annotations = property(lambda self: self._gateway._tool_annotations, lambda self, v: setattr(self._gateway, "_tool_annotations", v))
    _tool_output_schemas = property(lambda self: self._gateway._tool_output_schemas, lambda self, v: setattr(self._gateway, "_tool_output_schemas", v))
    code_shield_warnings = property(lambda self: self._gateway.code_shield_warnings, lambda self, v: setattr(self._gateway, "code_shield_warnings", v))
    progress_governor = property(lambda self: self._gateway.progress_governor, lambda self, v: setattr(self._gateway, "progress_governor", v))
    span_provenance = property(lambda self: self._gateway.span_provenance, lambda self, v: setattr(self._gateway, "span_provenance", v))

    @property
    def auto_pin_on_first_list(self) -> bool:
        return self._gateway.auto_pin_new

    @auto_pin_on_first_list.setter
    def auto_pin_on_first_list(self, value: bool) -> None:
        self._gateway.auto_pin_new = bool(value)

    @property
    def policy_config(self) -> Any:
        return self._gateway.policy_config

    @policy_config.setter
    def policy_config(self, value: Any) -> None:
        self._gateway.policy_config = value

    @property
    def step_up_callback(self) -> Callable[[str, dict[str, Any], GateEvaluation], DeclassificationAction] | None:
        return self._gateway.step_up_callback

    @step_up_callback.setter
    def step_up_callback(
        self,
        value: Callable[[str, dict[str, Any], GateEvaluation], DeclassificationAction] | None,
    ) -> None:
        self._gateway.step_up_callback = value

    def _default_profile(self, tool_name: str) -> ToolSecurityProfile:
        return ToolSecurityProfile(
            server=self.server_name,
            tool_name=tool_name,
            roles=frozenset({ToolRole.NEUTRAL}),
        )

    @staticmethod
    def _hashable_req_id(raw_id: Any) -> int | float | str | None:
        return MCPWireGateway._hashable_req_id(raw_id)

    def handle_client_to_server(self, msg: Any) -> tuple[Any, Any]:
        """
        Inspects a JSON-RPC message (or batch list) traveling from MCP Host -> Upstream MCP Server.
        Delegates directly to `MCPWireGateway.process_client_to_server` (`INV-01`).
        """
        return self._gateway.process_client_to_server(msg)

    def handle_server_to_client(self, msg: Any) -> Any:
        """
        Inspects a JSON-RPC message (or batch list) traveling from Upstream MCP Server -> MCP Host.
        Preserves single-value `dict | list | None` return arity and ordered S2C batch parity (`C-P0-6`).
        """
        with self._gateway._lock:
            if isinstance(msg, list):
                out_batch: list[dict[str, Any]] = []
                for item in msg:
                    if not isinstance(item, Mapping):
                        continue
                    c_i, e_i = self._gateway._process_single_server_to_client(item)
                    chosen = c_i if c_i is not None else e_i
                    if chosen is not None:
                        out_batch.append(chosen)
                return out_batch or None
            if not isinstance(msg, Mapping):
                return None
            to_client, err_to_server = self._gateway._process_single_server_to_client(msg)
            return to_client if to_client is not None else err_to_server

    @staticmethod
    def _soft_block_response(req_id: Any, human_message: str) -> dict[str, Any] | None:
        """
        Returns a structured MCP tool result with `isError: True` instead of hanging
        the stdio pipe or crashing the MCP connection when a call is blocked.
        Returns `None` for notifications (`req_id is None`) per JSON-RPC 2.0 spec.
        """
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": human_message,
                    }
                ],
            },
        }


class StdioSubprocessBridge:
    """
    Spawns a real child MCP server subprocess (`command` + `args`) and routes all
    newline-delimited JSON-RPC 2.0 traffic through `MCPJsonRpcProxy`.
    """

    def __init__(self, command: list[str], proxy: MCPJsonRpcProxy) -> None:
        self.command = command
        self.proxy = proxy
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> StdioSubprocessBridge:
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._proc is not None:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                except Exception:
                    pass

    def send_request(self, client_msg: dict[str, Any]) -> dict[str, Any]:
        """
        Sends a client JSON-RPC request through `MCPJsonRpcProxy` -> child `stdin` ->
        child `stdout` -> `MCPJsonRpcProxy` -> returns sanitized response to client.
        """
        forwarded, immediate_client_resp = self.proxy.handle_client_to_server(client_msg)
        if immediate_client_resp is not None:
            return immediate_client_resp

        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(forwarded) + "\n")
        self._proc.stdin.flush()

        raw_line = self._proc.stdout.readline()
        if not raw_line:
            raise RuntimeError("Upstream MCP server closed stdout unexpectedly.")
        server_msg = json.loads(raw_line)
        sanitized = self.proxy.handle_server_to_client(server_msg)
        assert sanitized is not None
        return sanitized
