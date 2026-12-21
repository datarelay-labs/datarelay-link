#!/usr/bin/env python3
"""Official MCP Python SDK Streamable HTTP client used for protocol interop."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys


async def run(url: str, token: str, endpoint: str, path: str, ca: str = "",
              denied_path: str = "") -> dict:
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    import httpx2

    headers = {"Authorization": "Bearer %s" % token}
    kwargs = {"headers": headers, "timeout": httpx2.Timeout(30.0, read=60.0)}
    if ca:
        kwargs["verify"] = ca
    out = {
        "protocol": None,
        "initialize_protocol": None,
        "initialize_server": None,
        "tools": [],
        "tool_meta": [],
        "list_hosts": None,
        "system": None,
        "read": None,
        "denied": None,
    }
    async with httpx2.AsyncClient(**kwargs) as http:
        async with streamable_http_client(url, http_client=http, terminate_on_close=False) as streams:
            read_stream, write_stream = streams[0], streams[1]
            async with ClientSession(read_stream, write_stream) as session:
                # Handshake-era initialize (OpenAI Plugin / classic MCP hosts).
                initialized = await session.initialize()
                out["initialize_protocol"] = str(getattr(initialized, "protocol_version", None) or "")
                server_info = getattr(initialized, "server_info", None)
                if server_info is not None:
                    out["initialize_server"] = {
                        "name": getattr(server_info, "name", None),
                        "version": getattr(server_info, "version", None),
                    }
                # Modern 2026 discover remains the preferred operational path.
                discovered = await session.discover()
                out["protocol"] = str(getattr(discovered, "protocolVersion", None) or session.protocol_version)
                tools = await session.list_tools()
                out["tools"] = [t.name for t in tools.tools]
                for tool in tools.tools:
                    ann = getattr(tool, "annotations", None)
                    out["tool_meta"].append(
                        {
                            "name": tool.name,
                            "title": getattr(tool, "title", None),
                            "readOnlyHint": getattr(ann, "read_only_hint", None) if ann else None,
                            "destructiveHint": getattr(ann, "destructive_hint", None) if ann else None,
                            "openWorldHint": getattr(ann, "open_world_hint", None) if ann else None,
                        }
                    )
                hosts = await session.call_tool("list_hosts", {})
                out["list_hosts"] = _text(hosts)
                if endpoint == "server:self":
                    info = await session.call_tool("get_server", {})
                    read = await session.call_tool("server_read_file", {"path": path})
                    denied = await session.call_tool("server_read_file", {"path": denied_path})
                else:
                    info = await session.call_tool("get_system_info", {"endpoint": endpoint})
                    read = await session.call_tool("read_file", {"endpoint": endpoint, "path": path})
                    denied = await session.call_tool("exec", {"endpoint": endpoint, "command": "id"})
                out["system"] = _text(info)
                out["read"] = _text(read)
                out["denied"] = _text(denied)
                out["read_structured"] = getattr(read, "structured_content", None)
                out["system_structured"] = getattr(info, "structured_content", None)
                out["read_error"] = bool(getattr(read, "is_error", False))
                out["denied_error"] = bool(getattr(denied, "is_error", False))
    return out


def _text(result) -> str:
    chunks = []
    content = getattr(result, "content", None) or []
    for item in content:
        chunks.append(getattr(item, "text", None) or str(item))
    if not chunks:
        return str(result)
    return "\n".join(chunks)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument("--ca", default="")
    parser.add_argument("--denied-path", default="")
    args = parser.parse_args()
    if args.endpoint == "server:self" and not args.denied_path:
        parser.error("--denied-path is required for Server-local interop")
    result = asyncio.run(run(args.url, args.token, args.endpoint, args.path, args.ca,
                             args.denied_path))
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
