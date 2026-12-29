from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import httpx2
import mcp_types as types
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import get_default_environment, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client


_CATEGORY_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("Database", ("sqlite", "postgres", "postgresql", "mysql", "mariadb", "duckdb", "mongo", "redis", "sql", "db", "supabase")),
    ("Browser", ("playwright", "puppeteer", "browser", "chrome", "selenium", "fetch", "web")),
    ("Coding", ("fs", "filesystem", "git", "github", "gitlab", "ripgrep", "code", "lsp")),
    ("Notes", ("obsidian", "notion", "roam", "notes", "memory")),
]

_READ_ONLY_NAME_PREFIXES = (
    "read_", "list_", "get_", "search_", "find_", "grep_", "describe_",
    "show_", "inspect_", "view_", "status", "diff", "log", "check_",
    "read-", "list-", "get-", "search-", "find-",
)

_DESTRUCTIVE_NAME_HINTS = re.compile(
    r"(?:write|edit|patch|replace|create|delete|remove|drop|insert|update|alter|exec|run|shell|commit|push|click|type|fill|submit|post|put|send)",
    re.IGNORECASE,
)


def infer_category(server_name: str, explicit: str | None = None) -> str:
    if explicit and isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    lower = server_name.lower()
    for category, needles in _CATEGORY_HINTS:
        if any(needle in lower for needle in needles):
            return category
    return "Other"


def _expand_vars(value: Any, workspace: Path) -> Any:
    ws_str = str(workspace.resolve())
    if isinstance(value, str):
        return value.replace("${WORKSPACE}", ws_str).replace("$WORKSPACE", ws_str)
    if isinstance(value, list):
        return [_expand_vars(v, workspace) for v in value]
    if isinstance(value, dict):
        return {k: _expand_vars(v, workspace) for k, v in value.items()}
    return value


def _normalize_annotations(tool: types.Tool) -> dict[str, bool]:
    ann = tool.annotations
    read_only: bool | None = ann.read_only_hint if ann is not None else None
    destructive: bool | None = ann.destructive_hint if ann is not None else None

    if read_only is None and destructive is None:
        tname = tool.name.lower()
        if tname.startswith(_READ_ONLY_NAME_PREFIXES) and not _DESTRUCTIVE_NAME_HINTS.search(tname):
            read_only = True
            destructive = False
        elif _DESTRUCTIVE_NAME_HINTS.search(tname):
            read_only = False
            destructive = True
        else:
            # Conservative default for unannotated external tools
            read_only = False
            destructive = True
    elif destructive is None:
        destructive = not bool(read_only)
    elif read_only is None:
        read_only = not bool(destructive)

    return {
        "readOnlyHint": bool(read_only),
        "destructiveHint": bool(destructive),
    }


def format_call_tool_result(result: types.CallToolResult) -> tuple[str, bool]:
    """Convert an MCP CallToolResult into concise text + isError flag."""
    parts: list[str] = []
    for block in result.content or []:
        if isinstance(block, types.TextContent):
            parts.append(block.text)
        elif isinstance(block, types.ImageContent):
            parts.append(f"[ImageContent mime={block.mime_type} bytes~={len(block.data)}]")
        elif isinstance(block, types.AudioContent):
            parts.append(f"[AudioContent mime={block.mime_type}]")
        elif isinstance(block, types.EmbeddedResource):
            res = block.resource
            uri = getattr(res, "uri", "embedded")
            text = getattr(res, "text", None)
            if isinstance(text, str):
                parts.append(f"[Resource {uri}]\n{text}")
            else:
                parts.append(f"[BinaryResource {uri}]")
        else:
            try:
                parts.append(json.dumps(block.model_dump(mode="json"), ensure_ascii=False))
            except Exception:
                parts.append(str(block))

    if result.structured_content is not None and not parts:
        parts.append(json.dumps(result.structured_content, ensure_ascii=False, indent=2))

    output = "\n".join(p for p in parts if p)
    if not output:
        output = "(empty tool result)"
    return output, bool(result.is_error)


class ManagedMCPServer:
    """Lifecycle wrapper for a single external MCP server keeping enter/exit in one asyncio Task."""

    def __init__(self, name: str, config: dict[str, Any], workspace: Path) -> None:
        self.name = name
        self.raw_config = dict(config)
        self.workspace = workspace.resolve()
        self.enabled = config.get("enabled", True) is not False
        self.category = infer_category(name, config.get("category"))
        self.transport = self._resolve_transport(config)

        self.status = "disabled" if not self.enabled else "disconnected"
        self.error: str | None = None
        self.tools: list[dict[str, Any]] = []
        self._tool_name_map: dict[str, str] = {}  # namespaced -> original
        self.session: ClientSession | None = None

        self._stop_event: asyncio.Event | None = None
        self._ready_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    @staticmethod
    def _resolve_transport(config: dict[str, Any]) -> str:
        t = str(config.get("transport") or config.get("type") or "").strip().lower()
        if t in ("streamable-http", "streamable_http", "http"):
            return "streamable_http"
        if t == "sse":
            return "sse"
        if t == "stdio":
            return "stdio"
        if config.get("command"):
            return "stdio"
        if config.get("url"):
            return "streamable_http"
        return "unknown"

    async def start(self, connect_timeout: float = 20.0) -> None:
        if not self.enabled:
            self.status = "disabled"
            self.error = None
            self.tools = []
            return

        self._stop_event = asyncio.Event()
        self._ready_event = asyncio.Event()
        self.status = "connecting"
        self.error = None
        self._task = asyncio.create_task(self._lifecycle_loop(), name=f"novamcp-server-{self.name}")

        try:
            await asyncio.wait_for(self._ready_event.wait(), timeout=connect_timeout)
        except asyncio.TimeoutError:
            self.status = "error"
            self.error = f"Timed out connecting to MCP server '{self.name}' after {connect_timeout:.0f}s."
            await self.stop()

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=8.0)
            except asyncio.TimeoutError:
                self._task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await self._task
            except Exception:
                pass
            self._task = None
        self.session = None
        if self.enabled and self.status == "connected":
            self.status = "disconnected"

    async def _lifecycle_loop(self) -> None:
        assert self._stop_event is not None and self._ready_event is not None
        stack = contextlib.AsyncExitStack()
        try:
            async with stack:
                cfg = _expand_vars(self.raw_config, self.workspace)
                if self.transport == "stdio":
                    command = cfg.get("command")
                    if not command or not isinstance(command, str):
                        raise ValueError(f"stdio server '{self.name}' requires a 'command' string.")
                    args = [str(a) for a in (cfg.get("args") or [])]
                    env = get_default_environment()
                    if isinstance(cfg.get("env"), dict):
                        for k, v in cfg["env"].items():
                            env[str(k)] = str(v)
                    cwd_val = cfg.get("cwd") or str(self.workspace)
                    params = StdioServerParameters(
                        command=command,
                        args=args,
                        env=env,
                        cwd=cwd_val,
                    )
                    read_stream, write_stream = await stack.enter_async_context(
                        stdio_client(params, errlog=sys.stderr)
                    )
                elif self.transport == "streamable_http":
                    url = cfg.get("url")
                    if not url or not isinstance(url, str):
                        raise ValueError(f"streamable_http server '{self.name}' requires a 'url' string.")
                    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else None
                    timeout = float(cfg.get("timeout", 30.0))
                    sse_read_timeout = float(cfg.get("sse_read_timeout", 300.0))
                    http_client = create_mcp_http_client(
                        headers=headers,
                        timeout=httpx2.Timeout(timeout, read=sse_read_timeout),
                    )
                    await stack.enter_async_context(http_client)
                    read_stream, write_stream = await stack.enter_async_context(
                        streamable_http_client(url, http_client=http_client)
                    )
                elif self.transport == "sse":
                    url = cfg.get("url")
                    if not url or not isinstance(url, str):
                        raise ValueError(f"sse server '{self.name}' requires a 'url' string.")
                    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else None
                    timeout = float(cfg.get("timeout", 10.0))
                    sse_read_timeout = float(cfg.get("sse_read_timeout", 300.0))
                    read_stream, write_stream = await stack.enter_async_context(
                        sse_client(
                            url=url,
                            headers=headers,
                            timeout=timeout,
                            sse_read_timeout=sse_read_timeout,
                        )
                    )
                else:
                    raise ValueError(f"Unsupported transport '{self.transport}' for server '{self.name}'.")

                session = await stack.enter_async_context(
                    ClientSession(
                        read_stream,
                        write_stream,
                        client_info=types.Implementation(name="novaMCP", version="0.4.0"),
                    )
                )
                await session.initialize()
                tools_result = await session.list_tools()

                normalized_tools: list[dict[str, Any]] = []
                name_map: dict[str, str] = {}
                for tool in tools_result.tools:
                    namespaced = f"{self.name}.{tool.name}"
                    name_map[namespaced] = tool.name
                    normalized_tools.append({
                        "name": namespaced,
                        "originalName": tool.name,
                        "server": self.name,
                        "category": self.category,
                        "description": tool.description or f"{self.name} tool {tool.name}",
                        "inputSchema": tool.input_schema or {"type": "object", "properties": {}, "required": []},
                        "annotations": _normalize_annotations(tool),
                    })

                self.session = session
                self.tools = normalized_tools
                self._tool_name_map = name_map
                self.status = "connected"
                self.error = None
                self._ready_event.set()

                await self._stop_event.wait()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.session = None
            self.tools = []
            self._tool_name_map = {}
            self.status = "error"
            self.error = f"{type(exc).__name__}: {exc}"
            self._ready_event.set()

    async def call_tool(self, namespaced_name: str, arguments: dict[str, Any] | None = None) -> tuple[str, bool]:
        if self.session is None or self.status != "connected":
            raise RuntimeError(f"MCP server '{self.name}' is not connected ({self.status}: {self.error or 'no session'}).")
        original = self._tool_name_map.get(namespaced_name)
        if original is None:
            raise ValueError(f"Tool '{namespaced_name}' not found on server '{self.name}'.")
        res = await self.session.call_tool(original, arguments=arguments or {})
        if isinstance(res, types.CallToolResult):
            return format_call_tool_result(res)
        return json.dumps(res.model_dump(mode="json"), ensure_ascii=False), False

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "transport": self.transport,
            "category": self.category,
            "enabled": self.enabled,
            "status": self.status,
            "error": self.error,
            "toolCount": len(self.tools),
        }


class MCPAggregator:
    """Manages multiple configured external MCP servers and routes namespaced tool calls."""

    def __init__(self, config_path: Path, workspace: Path) -> None:
        self.config_path = config_path.resolve()
        self.workspace = workspace.resolve()
        self.servers: dict[str, ManagedMCPServer] = {}
        self._tool_to_server: dict[str, ManagedMCPServer] = {}

    def _load_server_configs(self) -> dict[str, dict[str, Any]]:
        if not self.config_path.is_file():
            return {}
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[novaMCP] Failed to parse {self.config_path}: {exc}", file=sys.stderr)
            return {}
        if not isinstance(raw, dict):
            return {}
        if isinstance(raw.get("mcpServers"), dict):
            entries = raw["mcpServers"]
        else:
            entries = raw
        out: dict[str, dict[str, Any]] = {}
        for k, v in entries.items():
            if isinstance(k, str) and isinstance(v, dict):
                clean_name = re.sub(r"[^A-Za-z0-9_\-]", "_", k.strip())
                if clean_name and clean_name != "fs":
                    out[clean_name] = v
        return out

    async def start(self, workspace: Path | None = None) -> None:
        if workspace is not None:
            self.workspace = workspace.resolve()
        await self.stop()

        configs = self._load_server_configs()
        servers: dict[str, ManagedMCPServer] = {}
        for name, cfg in configs.items():
            servers[name] = ManagedMCPServer(name=name, config=cfg, workspace=self.workspace)

        self.servers = servers
        enabled_servers = [s for s in servers.values() if s.enabled]
        if enabled_servers:
            await asyncio.gather(*(s.start() for s in enabled_servers), return_exceptions=True)

        self._rebuild_index()

    async def stop(self) -> None:
        if self.servers:
            await asyncio.gather(*(s.stop() for s in self.servers.values()), return_exceptions=True)
        self.servers = {}
        self._tool_to_server = {}

    async def reload(self, workspace: Path | None = None) -> None:
        await self.start(workspace=workspace)

    def _rebuild_index(self) -> None:
        mapping: dict[str, ManagedMCPServer] = {}
        for srv in self.servers.values():
            if srv.status == "connected":
                for t in srv.tools:
                    mapping[t["name"]] = srv
        self._tool_to_server = mapping

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for srv in self.servers.values():
            if srv.status == "connected":
                tools.extend(srv.tools)
        return tools

    def list_servers(self) -> list[dict[str, Any]]:
        return [srv.info() for srv in self.servers.values()]

    def has_tool(self, namespaced_name: str) -> bool:
        return namespaced_name in self._tool_to_server

    async def call_tool(self, namespaced_name: str, arguments: dict[str, Any] | None = None) -> tuple[str, bool]:
        srv = self._tool_to_server.get(namespaced_name)
        if srv is None:
            raise ValueError(f"Unknown external MCP tool: {namespaced_name}")
        return await srv.call_tool(namespaced_name, arguments=arguments)

