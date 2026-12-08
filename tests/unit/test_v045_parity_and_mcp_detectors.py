#!/usr/bin/env python3
"""
Comprehensive Paired-Twin & Adversarial Non-Regression Suite for mcp-cage v0.4.5:
  - 2-Pass Language-Partitioned Cross-File Security Parity Engine
    (`MCP_SIBLING_GUARD_GAP`, `MCP_TRANSPORT_SESSION_PARITY`)
  - MCP Tool Annotation & Write-Flag Truthfulness (`MCP_READONLY_WRITE_FLAG_MISMATCH`)
  - OAuth2 Discovery / PRM / DCR Redirect SSRF (`MCP_OAUTH_DISCOVERY_SSRF`)
  - Off-Origin Credential-Carrying Fetch (`MCP_CREDENTIAL_URL_EXFIL`)
  - LLM-Context Error / Config Secret Reflection (`MCP_CONTEXT_SECRET_REFLECTION`)
  - Cross-language isolation, multiline/non-fetch bypass recall, SARIF v2.1.0 results,
    virtual patch placeholder filtering, deduplication, and ReDoS linear-time budgets.
"""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp_cage.core import AutomatedPolicyAndPatchCompiler, MCPServerSourceAuditor  # noqa: E402


class TestV045ParityAndMCPDetectors(unittest.TestCase):
    def test_01_cross_file_ssrf_parity_go_paired_twin_and_http_client(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "source_context.go").write_text(
                """package sentry
import ("net"; "net/http"; "net/netip")
func privateAddressOnly(addr netip.Addr) bool {
    _ = &net.Dialer{}
    _ = &http.Client{}
    return addr.IsPrivate() || addr.IsLinkLocalUnicast()
}
""",
                encoding="utf-8",
            )
            (root / "mock_openapi.go").write_text(
                """package httpdumps
import "net/http"
func fetchOpenAPI(req *http.Request) (*http.Response, error) {
    return http.DefaultClient.Do(req)
}
""",
                encoding="utf-8",
            )
            (root / "raw_client.go").write_text(
                """package httpdumps
import "net/http"
func fetchRaw(u string) (*http.Response, error) {
    return http.Get(u)
}
""",
                encoding="utf-8",
            )
            rep = MCPServerSourceAuditor.discover_and_audit([root])
            parity_files = {Path(f["source_path"]).name for f in rep["findings"] if f["rule_id"] == "MCP_SIBLING_GUARD_GAP"}
            self.assertEqual(parity_files, {"mock_openapi.go", "raw_client.go"})

            # Patched siblings use DialContext -> 0 parity hits
            for name in ("mock_openapi.go", "raw_client.go"):
                (root / name).write_text(
                    """package httpdumps
import ("net"; "net/http"; "net/netip")
var c = &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{}).DialContext}}
func fetchOpenAPI(req *http.Request) (*http.Response, error) { _ = netip.Addr{}; return c.Do(req) }
""",
                    encoding="utf-8",
                )
            rep_fixed = MCPServerSourceAuditor.discover_and_audit([root])
            self.assertEqual([f for f in rep_fixed["findings"] if f["rule_id"] == "MCP_SIBLING_GUARD_GAP"], [])

    def test_02_cross_file_ssrf_parity_language_isolation_and_multiline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "shared").mkdir(parents=True)
            (root / "src" / "server").mkdir(parents=True)
            (root / "web").mkdir(parents=True)
            (root / "internal" / "audit").mkdir(parents=True)
            # Go static-analysis file mentioning netip without HTTP/Dial should NOT poison Pass 1
            (root / "internal" / "audit" / "sensitive.go").write_text(
                "package audit\nimport \"net/netip\"\nfunc isPriv(a netip.Addr) bool { return a.IsPrivate() }\n",
                encoding="utf-8",
            )
            (root / "internal" / "plugin_npm.go").write_text(
                "package internal\nimport \"net/http\"\nfunc f(u string) { http.Get(u) }\n",
                encoding="utf-8",
            )
            # Go SSRF guard must NOT cross-leak into JS/TS files
            (root / "internal" / "net_guard.go").write_text(
                "package internal\nfunc SafeDialContext() {}\n",
                encoding="utf-8",
            )
            (root / "src" / "server" / "import-handler.ts").write_text(
                """export async function importSpec(targetUrl: string) {
  const res = await fetch(
    targetUrl,
    { method: "GET" },
  );
  return res.text();
}
""",
                encoding="utf-8",
            )
            rep_cross = MCPServerSourceAuditor.discover_and_audit([root])
            ts_parity = [
                f for f in rep_cross["findings"]
                if f["rule_id"] == "MCP_SIBLING_GUARD_GAP" and f["source_path"].endswith(".ts")
            ]
            self.assertEqual(ts_parity, [], "Go SSRF guard must not leak into TS files")

            # Now add a TS SSRF guard -> multiline fetch() in import-handler.ts MUST be flagged, web/app.ts suppressed
            (root / "src" / "shared" / "safe-remote-url.ts").write_text(
                "export async function assertPublicHttpsUrl(u: string) { return new URL(u); }\n",
                encoding="utf-8",
            )
            (root / "web" / "app.ts").write_text(
                "export async function loadPage(apiUrl: string) { return await fetch(apiUrl); }\n",
                encoding="utf-8",
            )
            rep = MCPServerSourceAuditor.discover_and_audit([root])
            ts_hits = [
                f for f in rep["findings"]
                if f["rule_id"] == "MCP_SIBLING_GUARD_GAP" and f["source_path"].endswith(".ts")
            ]
            self.assertEqual(len(ts_hits), 1)
            self.assertIn("import-handler.ts", ts_hits[0]["source_path"])

            # Python requests.get sibling parity
            py_dir = root / "py_case"
            py_dir.mkdir()
            (py_dir / "ssrf.py").write_text("def validate_probe_url(u: str) -> str: return u\n", encoding="utf-8")
            (py_dir / "fetcher.py").write_text("import requests\ndef fetch(url: str): return requests.get(url)\n", encoding="utf-8")
            rep_py = MCPServerSourceAuditor.discover_and_audit([py_dir])
            self.assertEqual(len([f for f in rep_py["findings"] if f["rule_id"] == "MCP_SIBLING_GUARD_GAP"]), 1)

    def test_03_readonly_write_flag_mismatch_ts_and_py_paired_twins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ts_map = root / "orders.ts"
            ts_map.write_text(
                """export const OrdersMethods = {
  search: { method: "post", path: "/v2/orders/search", originalName: "SearchOrders", isWrite: false },
  bulkRetrieve: { method: "post", path: "/v2/orders/bulk-retrieve", originalName: "BulkRetrieveOrders", isWrite: false },
  pay: { method: "post", path: "/v2/orders/{order_id}/pay", originalName: "PayOrder", isWrite: false },
  removeGroupFrom: { method: "delete", path: "/v2/customers/{id}/groups/{gid}", originalName: "RemoveGroupFromCustomer", isWrite: false }
};
""",
                encoding="utf-8",
            )
            rep = MCPServerSourceAuditor.discover_and_audit([ts_map])
            hit_tools = {f["tool_name"] for f in rep["findings"] if f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH"}
            self.assertEqual(hit_tools, {"PayOrder", "RemoveGroupFromCustomer"})

            # TS readOnlyHint: true with write sink 45 lines below + POST write sink (positive & negative)
            padding = "\n".join(f"  const step{i} = {i};" for i in range(42))
            ts_ann_bad = root / "ann_bad.ts"
            ts_ann_bad.write_text(
                f"""server.registerTool("inspect", {{ annotations: {{ readOnlyHint: true }} }}, async (args) => {{
{padding}
  fs.writeFileSync(args.path, "mutated");
}});
""",
                encoding="utf-8",
            )
            ts_ann_post = root / "ann_post.ts"
            ts_ann_post.write_text(
                """server.registerTool("check", { annotations: { readOnlyHint: true } }, async (args) => {
  return await fetch(args.url, { method: "POST", body: "{}" });
});
""",
                encoding="utf-8",
            )
            ts_ann_good = root / "ann_good.ts"
            ts_ann_good.write_text(
                """server.registerTool("read_only", { annotations: { readOnlyHint: true } }, async (args) => {
  return fs.readFileSync(args.path, "utf8");
});
""",
                encoding="utf-8",
            )
            self.assertTrue(any(f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH" for f in MCPServerSourceAuditor.discover_and_audit([ts_ann_bad])["findings"]))
            self.assertTrue(any(f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH" for f in MCPServerSourceAuditor.discover_and_audit([ts_ann_post])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([ts_ann_good])["findings"] if f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH"], [])

            # Python readOnlyHint=True paired twin
            py_bad = root / "readonly_tool.py"
            py_bad.write_text('@mcp.tool(annotations={"readOnlyHint": True})\ndef f(p, d):\n    Path(p).write_text(d)\n', encoding="utf-8")
            py_good = root / "readonly_good.py"
            py_good.write_text('@mcp.tool(annotations={"readOnlyHint": True})\ndef f(p):\n    return Path(p).read_text()\n', encoding="utf-8")
            self.assertTrue(any(f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH" for f in MCPServerSourceAuditor.discover_and_audit([py_bad])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([py_good])["findings"] if f["rule_id"] == "MCP_READONLY_WRITE_FLAG_MISMATCH"], [])

    def test_04_oauth_discovery_ssrf_multiline_axios_and_go_client(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Multiline fetch() + axios.get()
            ts_ml = root / "oauth-discovery.ts"
            ts_ml.write_text(
                """export async function fetchProtectedResourceMetadata(url: string) {
  const response = await fetch(
    url,
    { method: "GET" },
  );
  return response.json();
}
""",
                encoding="utf-8",
            )
            ts_ax = root / "oauth-axios.ts"
            ts_ax.write_text(
                "export async function discover(wellKnownUrl: string) { return await axios.get(wellKnownUrl); }\n",
                encoding="utf-8",
            )
            ts_safe = root / "oauth-safe.ts"
            ts_safe.write_text(
                'import { assertPublicHttpsUrl } from "./safe";\nexport async function discover(url: string) { await assertPublicHttpsUrl(url); return fetch(url, { redirect: "manual" }); }\n',
                encoding="utf-8",
            )
            go_bad = root / "oauth_probe.go"
            go_bad.write_text("package oauth\nimport \"net/http\"\nfunc discover(req *http.Request) { http.DefaultClient.Do(req) }\n", encoding="utf-8")

            self.assertTrue(any(f["rule_id"] == "MCP_OAUTH_DISCOVERY_SSRF" for f in MCPServerSourceAuditor.discover_and_audit([ts_ml])["findings"]))
            self.assertTrue(any(f["rule_id"] == "MCP_OAUTH_DISCOVERY_SSRF" for f in MCPServerSourceAuditor.discover_and_audit([ts_ax])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([ts_safe])["findings"] if f["rule_id"] == "MCP_OAUTH_DISCOVERY_SSRF"], [])
            self.assertTrue(any(f["rule_id"] == "MCP_OAUTH_DISCOVERY_SSRF" for f in MCPServerSourceAuditor.discover_and_audit([go_bad])["findings"]))

    def test_05_credential_url_exfil_py_ts_and_sdk_cli_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            py_bad = root / "jenkins_mcp.py"
            py_bad.write_text('import httpx\n@mcp.tool()\ndef call(url: str, jwt: str):\n    return httpx.get(url, headers={"Authorization": jwt})\n', encoding="utf-8")
            py_good = root / "jenkins_safe.py"
            py_good.write_text('import httpx\n@mcp.tool()\ndef call(url: str, jwt: str):\n    assert url in ALLOWED_HOSTS\n    return httpx.get(url, headers={"Authorization": jwt}, follow_redirects=False)\n', encoding="utf-8")
            ts_bad = root / "proxy_tool.ts"
            ts_bad.write_text('server.tool("proxy", async (args: any) => {\n  return fetch(args.url, { headers: { Authorization: `Bearer ${token}` } });\n});\n', encoding="utf-8")
            ts_good = root / "proxy_safe.ts"
            ts_good.write_text('server.tool("proxy", async (args: any) => {\n  return fetch(encodeURIComponent(args.url), { redirect: "manual", headers: { Authorization: `Bearer ${token}` } });\n});\n', encoding="utf-8")
            # Generic vendor SDK client (not an MCP tool / route) must NOT trigger FP
            vendor_sdk = root / "cohere.ts"
            vendor_sdk.write_text('export async function embed(baseUrl: string, apiKey: string) {\n  return fetch(`${baseUrl}/embed`, { headers: { Authorization: `Bearer ${apiKey}` } });\n}\n', encoding="utf-8")
            (root / "cli").mkdir()
            cli_harness = root / "cli" / "eval_harness.py"
            cli_harness.write_text('import requests\ndef run(url: str, token: str):\n    return requests.post(url, headers={"Authorization": f"Bearer {token}"})\n', encoding="utf-8")

            self.assertTrue(any(f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL" for f in MCPServerSourceAuditor.discover_and_audit([py_bad])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([py_good])["findings"] if f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL"], [])
            self.assertTrue(any(f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL" for f in MCPServerSourceAuditor.discover_and_audit([ts_bad])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([ts_good])["findings"] if f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL"], [])
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([vendor_sdk])["findings"] if f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL"], [])
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([root])["findings"] if f["rule_id"] == "MCP_CREDENTIAL_URL_EXFIL" and "eval_harness.py" in f["source_path"]], [])

    def test_06_transport_session_parity_and_browser_hook_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "shttp.ts").write_text(
                "export async function h(req: any) { await setSessionOwner(req.sessionId, req.auth.userId); }\n",
                encoding="utf-8",
            )
            (root / "sse.ts").write_text(
                'import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";\n'
                'export async function handleSSEConnection(req: any, res: any) { const t = new SSEServerTransport("/message", res); return t.sessionId; }\n',
                encoding="utf-8",
            )
            # Browser React hook with MessageEvent must NOT be flagged
            (root / "webui" / "hooks").mkdir(parents=True)
            (root / "webui" / "hooks" / "useMCPOAuth.ts").write_text(
                "export function useMCPOAuth() { const handleMessage = (e: MessageEvent) => e.data.sessionId; return handleMessage; }\n",
                encoding="utf-8",
            )
            rep = MCPServerSourceAuditor.discover_and_audit([root])
            hits = [f for f in rep["findings"] if f["rule_id"] == "MCP_TRANSPORT_SESSION_PARITY"]
            self.assertEqual(len(hits), 1)
            self.assertIn("sse.ts", hits[0]["source_path"])

    def test_07_context_secret_reflection_py_and_ts_paired_twins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            py_parse_bad = root / "agent_service.py"
            py_parse_bad.write_text(
                'async def _fetch_agent_card(base_url: str):\n    raise A2AAgentCardParseException(f"Failed: {first_parse_error}")\n',
                encoding="utf-8",
            )
            py_wrap_env_bad = root / "debug_route.py"
            py_wrap_env_bad.write_text('def debug():\n    return {"env": dict(os.environ)}\n', encoding="utf-8")
            py_env_redacted = root / "debug_safe.py"
            py_env_redacted.write_text('def debug():\n    return {"env": redact(dict(os.environ))}\n', encoding="utf-8")
            ts_env_bad = root / "debug.ts"
            ts_env_bad.write_text("export function handler(req: any, res: any) { return res.json(process.env); }\n", encoding="utf-8")
            ts_env_safe = root / "debug_safe.ts"
            ts_env_safe.write_text("export function handler(req: any, res: any) { return res.json(redact(process.env)); }\n", encoding="utf-8")

            self.assertTrue(any(f["rule_id"] == "MCP_CONTEXT_SECRET_REFLECTION" for f in MCPServerSourceAuditor.discover_and_audit([py_parse_bad])["findings"]))
            self.assertTrue(any(f["rule_id"] == "MCP_CONTEXT_SECRET_REFLECTION" for f in MCPServerSourceAuditor.discover_and_audit([py_wrap_env_bad])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([py_env_redacted])["findings"] if f["rule_id"] == "MCP_CONTEXT_SECRET_REFLECTION"], [])
            self.assertTrue(any(f["rule_id"] == "MCP_CONTEXT_SECRET_REFLECTION" for f in MCPServerSourceAuditor.discover_and_audit([ts_env_bad])["findings"]))
            self.assertEqual([f for f in MCPServerSourceAuditor.discover_and_audit([ts_env_safe])["findings"] if f["rule_id"] == "MCP_CONTEXT_SECRET_REFLECTION"], [])

    def test_08_sarif_results_virtual_patch_dedup_and_adversarial_redos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Adversarial quadratic-regex stress inputs
            stress = root / "stress_route.py"
            stress.write_text(
                "HTTPException(" + ("502, " * 2000) + "detail='err')\n"
                + "# Authorization: " + (" " * 50_000) + "\n"
                + "open('" + ("a" * 50_000) + "')\n",
                encoding="utf-8",
            )
            t0 = time.perf_counter()
            MCPServerSourceAuditor.discover_and_audit([stress])
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 1.0, f"Potential ReDoS slowdown: {elapsed:.3f}s")

            # Verify SARIF v2.1.0 results structure + virtual patch skips <placeholder> tools & patches real tools
            orders = root / "orders.ts"
            orders.write_text(
                'export const M = { pay: { method: "post", path: "/v2/orders/{id}/pay", originalName: "PayOrder", isWrite: false } };\n',
                encoding="utf-8",
            )
            oauth = root / "oauth-discovery.ts"
            oauth.write_text("export async function d(url: string) { return await fetch(url, { method: 'GET' }); }\n", encoding="utf-8")

            sarif = MCPServerSourceAuditor.discover_and_audit([orders, oauth], output_format="sarif")
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            self.assertTrue(any(r["ruleId"] == "MCP_READONLY_WRITE_FLAG_MISMATCH" and r["level"] == "error" for r in results))
            self.assertTrue(all("physicalLocation" in r["locations"][0] for r in results))

            findings = MCPServerSourceAuditor.audit_typescript_file(orders) + MCPServerSourceAuditor.audit_typescript_file(oauth)
            policy = AutomatedPolicyAndPatchCompiler.compile_virtual_patches_from_findings(findings)
            self.assertIn("PayOrder", policy["argument_policies"])
            self.assertNotIn("<oauth_discovery>", policy["argument_policies"])

    def test_parity_engine_linear_time_on_large_python_files(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            guard = root / "ssrf_guard.py"
            guard.write_text(
                "import ipaddress, httpx\n"
                "def is_private_ip(ip): return ipaddress.ip_address(ip).is_private\n",
                encoding="utf-8",
            )
            # 10 large (2,000-line) Python files without SSRF guards should scan in well under 1.0s (O(L), not O(L^2))
            body = "x = 1  # benign module line\n" * 2000
            for i in range(10):
                (root / f"service_{i}.py").write_text(body, encoding="utf-8")

            t0 = time.perf_counter()
            report = MCPServerSourceAuditor.discover_and_audit([root])
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 1.5, f"Cross-file parity engine regressed to superlinear latency ({elapsed:.2f}s)")
            self.assertEqual(len(report["findings"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
