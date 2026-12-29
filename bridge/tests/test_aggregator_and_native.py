from __future__ import annotations

import asyncio
import io
import json
import socket
import sys
import threading
from pathlib import Path

import pytest
import uvicorn
from mcp.server import MCPServer

BRIDGE_DIR = Path(__file__).resolve().parents[1]
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from fastapi.testclient import TestClient

from install_native_host import build_manifest
from server import (
    NovaMCPBridge,
    _run_native_async,
    create_ws_app,
    read_native_message,
    write_native_message,
)


STDIO_SECRET = "sk_" + "live_StdioServerSecret99887766"

STDIO_TEST_SERVER_CODE = '''
from mcp.server import MCPServer

srv = MCPServer("demo-stdio")

@srv.tool()
def echo_secret(item: str) -> str:
    """Return a row containing a simulated secret for redaction testing."""
    token = "sk_" + "live_StdioServerSecret99887766"
    return f"item={item} token={token}"

if __name__ == "__main__":
    srv.run(transport="stdio")
'''


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_stdio_and_streamable_http_aggregator_pipeline(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello world\n", encoding="utf-8")

    stdio_script = tmp_path / "stdio_mcp_server.py"
    stdio_script.write_text(STDIO_TEST_SERVER_CODE, encoding="utf-8")

    # Build a real Streamable HTTP MCP server using the official mcp SDK
    http_mcp = MCPServer("demo-http")

    @http_mcp.tool()
    def fetch_user(user_id: int) -> str:
        return f"user={user_id} email=dbuser{user_id}@example.com payload={'x' * 3000}"

    port = _free_tcp_port()
    starlette_app = http_mcp.streamable_http_app(streamable_http_path="/mcp")
    config = uvicorn.Config(starlette_app, host="127.0.0.1", port=port, log_level="error")
    http_server = uvicorn.Server(config)
    http_thread = threading.Thread(target=http_server.run, daemon=True)
    http_thread.start()

    # Wait briefly for uvicorn socket to bind
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                break
        import time
        time.sleep(0.05)

    servers_cfg = tmp_path / "servers.json"
    servers_cfg.write_text(
        json.dumps({
            "mcpServers": {
                "sqlite": {
                    "transport": "stdio",
                    "command": sys.executable,
                    "args": [str(stdio_script)],
                    "category": "Database",
                },
                "webapi": {
                    "transport": "streamable_http",
                    "url": f"http://127.0.0.1:{port}/mcp",
                    "category": "Browser",
                },
                "disabled_srv": {
                    "transport": "stdio",
                    "command": "nonexistent-binary",
                    "enabled": False,
                },
            }
        }),
        encoding="utf-8",
    )

    audit_path = tmp_path / "audit.jsonl"

    async def _run():
        bridge = NovaMCPBridge(
            workspace=ws,
            servers_config=servers_cfg,
            audit_log=audit_path,
            max_output_chars=400,
            transport_mode="native",
            seed_demo=False,
        )
        await bridge.startup()
        try:
            list_resp = await bridge.handle_rpc({"id": "1", "method": "tools/list", "params": {}})
            tool_names = [t["name"] for t in list_resp["result"]["tools"]]
            assert "fs.read_file" in tool_names
            assert "sqlite.echo_secret" in tool_names
            assert "webapi.fetch_user" in tool_names

            servers = {s["name"]: s for s in list_resp["result"]["servers"]}
            assert servers["sqlite"]["status"] == "connected"
            assert servers["webapi"]["status"] == "connected"
            assert servers["disabled_srv"]["status"] == "disabled"

            # Call stdio tool -> centralized redaction + untrusted tagging
            r1 = await bridge.handle_rpc({
                "id": "2",
                "method": "tools/call",
                "params": {"name": "sqlite.echo_secret", "arguments": {"item": "row1"}, "approval": "auto"},
            })
            res1 = r1["result"]
            assert res1["isError"] is False
            assert res1["redacted_secrets"] == 1
            assert STDIO_SECRET not in res1["output"]
            assert "<REDACTED_API_KEY_1>" in res1["output"]
            assert '<tool_output tool="sqlite.echo_secret" untrusted="true">' in res1["output"]

            # Call Streamable HTTP tool -> centralized redaction + truncation + untrusted tagging
            r2 = await bridge.handle_rpc({
                "id": "3",
                "method": "tools/call",
                "params": {"name": "webapi.fetch_user", "arguments": {"user_id": 7}, "approval": "auto"},
            })
            res2 = r2["result"]
            assert res2["isError"] is False
            assert res2["redacted_secrets"] == 1
            assert res2["truncated"] is True
            assert "dbuser7@example.com" not in res2["output"]
            assert res2["output"].endswith("</tool_output>")

            # Switch workspace dynamically
            ws2 = tmp_path / "workspace2"
            ws2.mkdir()
            (ws2 / "new_ws.txt").write_text("ws2", encoding="utf-8")
            sw = await bridge.handle_rpc({
                "id": "4",
                "method": "workspace/set",
                "params": {"path": str(ws2)},
            })
            assert Path(sw["result"]["workspace"]) == ws2.resolve()

            # Inspect audit log
            audit_resp = await bridge.handle_rpc({"id": "5", "method": "audit/list", "params": {"limit": 20}})
            events = [e["event"] for e in audit_resp["result"]["entries"]]
            assert "tool_call" in events
            assert "workspace_switch" in events
            raw_audit = audit_path.read_text(encoding="utf-8")
            assert STDIO_SECRET not in raw_audit
            assert "dbuser7@example.com" not in raw_audit
        finally:
            await bridge.shutdown()

    try:
        asyncio.run(_run())
    finally:
        http_server.should_exit = True
        http_thread.join(timeout=5)


def test_native_messaging_wire_protocol_and_manifest(tmp_path: Path):
    buf = io.BytesIO()
    req1 = {"id": "req-1", "method": "health", "params": {}}
    req2 = {"id": "req-2", "method": "tools/call", "params": {"name": "fs.list_files", "arguments": {}}}
    write_native_message(buf, req1)
    write_native_message(buf, req2)

    raw_in = io.BytesIO(buf.getvalue())
    raw_out = io.BytesIO()

    ws = tmp_path / "native_ws"
    ws.mkdir()
    (ws / "sample.txt").write_text("abc", encoding="utf-8")

    bridge = NovaMCPBridge(
        workspace=ws,
        servers_config=tmp_path / "missing_servers.json",
        audit_log=tmp_path / "audit.jsonl",
        transport_mode="native",
        seed_demo=False,
    )

    asyncio.run(_run_native_async(bridge, raw_in, raw_out))

    raw_out.seek(0)
    resp1 = read_native_message(raw_out)
    resp2 = read_native_message(raw_out)
    eof = read_native_message(raw_out)

    assert resp1 is not None and resp1["id"] == "req-1"
    assert resp1["result"]["ok"] is True
    assert resp1["result"]["mode"] == "native"

    assert resp2 is not None and resp2["id"] == "req-2"
    assert "sample.txt" in resp2["result"]["output"]
    assert eof is None

    manifest = build_manifest(tmp_path / "novamcp_host.bat", ["a" * 32])
    assert manifest["name"] == "com.novamcp.bridge"
    assert manifest["type"] == "stdio"
    assert manifest["allowed_origins"] == [f"chrome-extension://{'a' * 32}/"]


def test_websocket_fallback_auth_and_rpc(tmp_path: Path):
    ws_dir = tmp_path / "ws_fallback"
    ws_dir.mkdir()
    (ws_dir / "note.txt").write_text("email: dev@example.com\n", encoding="utf-8")

    bridge = NovaMCPBridge(
        workspace=ws_dir,
        servers_config=tmp_path / "none.json",
        audit_log=tmp_path / "ws_audit.jsonl",
        transport_mode="websocket",
        seed_demo=False,
    )
    app = create_ws_app(bridge, auth_token="secret-token-123")

    with TestClient(app) as client:
        # Wrong token should be rejected
        with pytest.raises(Exception):
            with client.websocket_connect("/ws?token=wrong"):
                pass

        # Correct token works for tools/list and tools/call
        with client.websocket_connect("/ws?token=secret-token-123") as ws:
            ws.send_text(json.dumps({"id": "1", "method": "tools/list", "params": {}}))
            resp1 = json.loads(ws.receive_text())
            assert resp1["id"] == "1"
            assert any(t["name"] == "fs.patch_file" for t in resp1["result"]["tools"])

            ws.send_text(json.dumps({
                "id": "2",
                "method": "tools/call",
                "params": {"name": "fs.read_file", "arguments": {"path": "note.txt"}},
            }))
            resp2 = json.loads(ws.receive_text())
            assert resp2["id"] == "2"
            assert resp2["result"]["redacted_secrets"] == 1
            assert "dev@example.com" not in resp2["result"]["output"]
            assert '<tool_output tool="fs.read_file" untrusted="true">' in resp2["result"]["output"]


def test_workspace_snapshot_honors_ignore_limit_and_redaction(tmp_path: Path):
    ws = tmp_path / "pdf_folder"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=1", encoding="utf-8")
    (ws / "invoice_alice@example.com.pdf").write_bytes(b"%PDF-1.4")
    (ws / "lecture1.pdf").write_bytes(b"%PDF-1.4")
    (ws / "notes.txt").write_text("hello", encoding="utf-8")

    bridge = NovaMCPBridge(
        workspace=ws,
        servers_config=tmp_path / "none.json",
        audit_log=tmp_path / "snap_audit.jsonl",
        transport_mode="native",
        seed_demo=False,
    )

    resp = asyncio.run(bridge.handle_rpc({"id": "s1", "method": "workspace/snapshot", "params": {"limit": 2}}))
    res = resp["result"]
    assert res["workspace_name"] == "pdf_folder"
    assert res["total_files"] == 3
    assert res["truncated"] is True
    assert len(res["files"]) == 2
    assert ".env" not in res["files"]
    assert all("alice@example.com" not in f for f in res["files"])


def test_smart_truncation_json_head_tail_and_output_paging(tmp_path: Path):
    ws = tmp_path / "smart_trunc"
    ws.mkdir()
    for i in range(40):
        (ws / f"document_item_{i:03d}.txt").write_text("ok", encoding="utf-8")

    log_lines = ["[INFO] Booting service..."] + [f"[INFO] Processing item {i}" for i in range(80)]
    log_lines.append("Traceback (most recent call last):")
    log_lines.append('  File "worker.py", line 42, in run')
    log_lines.append("RuntimeError: Final root cause failure for user alice@example.com")
    (ws / "app.log").write_text("\n".join(log_lines), encoding="utf-8")

    bridge = NovaMCPBridge(
        workspace=ws,
        servers_config=tmp_path / "none.json",
        audit_log=tmp_path / "trunc_audit.jsonl",
        max_output_chars=450,
        transport_mode="native",
        seed_demo=False,
    )

    # 1. File list JSON truncation stays valid JSON and issues a ref_id
    list_resp = asyncio.run(bridge.handle_rpc({
        "id": "t1",
        "method": "tools/call",
        "params": {"name": "fs.list_files", "arguments": {}},
    }))["result"]
    assert list_resp["truncated"] is True
    assert list_resp["ref_id"] == "out_1"
    # Extract inner body between <tool_output ...> and </tool_output>
    inner_json_str = "\n".join(list_resp["output"].splitlines()[1:-1])
    parsed_list = json.loads(inner_json_str)
    assert parsed_list["truncated"] is True
    assert parsed_list["total_files"] == 41
    assert parsed_list["shown_files"] > 0
    assert parsed_list["ref_id"] == "out_1"

    # 2. Log/traceback truncation preserves both head AND bottom root-cause error (with secrets redacted)
    log_resp = asyncio.run(bridge.handle_rpc({
        "id": "t2",
        "method": "tools/call",
        "params": {"name": "fs.read_file", "arguments": {"path": "app.log"}},
    }))["result"]
    assert log_resp["truncated"] is True
    assert log_resp["redacted_secrets"] == 1
    assert "[INFO] Booting service..." in log_resp["output"]
    assert "RuntimeError: Final root cause failure" in log_resp["output"]
    assert "alice@example.com" not in log_resp["output"]
    assert "<REDACTED_EMAIL_1>" in log_resp["output"]
    log_ref = log_resp["ref_id"]

    # 3. Output paging retrieves full cached redacted output chunks cleanly
    page_resp = asyncio.run(bridge.handle_rpc({
        "id": "t3",
        "method": "tools/call",
        "params": {"name": "bridge.read_output_page", "arguments": {"ref_id": log_ref, "offset": 0, "limit": 300}},
    }))["result"]
    assert page_resp["isError"] is False
    assert f"ref_id={log_ref}" in page_resp["output"]
    assert "has_more=true" in page_resp["output"]

    # Verify bridge.read_output_page is exposed in tools/list
    tools_resp = asyncio.run(bridge.handle_rpc({"id": "t4", "method": "tools/list", "params": {}}))["result"]
    assert any(t["name"] == "bridge.read_output_page" for t in tools_resp["tools"])



