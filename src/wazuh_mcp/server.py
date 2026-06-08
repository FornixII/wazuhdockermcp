#!/usr/bin/env python3
"""Wazuh MCP server.

Exposes the Wazuh management API (agents, groups, cluster, MITRE, tasks, RBAC)
and the Wazuh indexer (alerts, vulnerabilities) as MCP tools. Designed to run as
a Docker container over streamable HTTP, but stdio and SSE transports are also
supported via the MCP_TRANSPORT environment variable.
"""

from __future__ import annotations

import sys

from mcp.server.fastmcp import FastMCP

from .clients import WazuhIndexerClient, WazuhServerClient
from .config import Config
from .tools import agents, cluster, groups, indexer, manager, mitre

CONFIG = Config.from_env()

mcp = FastMCP("wazuh_mcp", host=CONFIG.host, port=CONFIG.port)

# Persistent clients shared across all tool calls.
_server_client = WazuhServerClient(CONFIG)
_indexer_client = WazuhIndexerClient(CONFIG) if CONFIG.indexer_enabled else None

# Register server-API tool groups.
agents.register(mcp, _server_client)
groups.register(mcp, _server_client)
cluster.register(mcp, _server_client)
mitre.register(mcp, _server_client)
manager.register(mcp, _server_client)

# Register indexer-backed tools only when the indexer is enabled.
if _indexer_client is not None:
    indexer.register(mcp, _indexer_client, CONFIG.alerts_index, CONFIG.vuln_index)


def main() -> None:
    """Console-script / module entrypoint."""
    # Accept either hyphen or underscore spelling for convenience.
    transport = CONFIG.transport.strip().lower().replace("_", "-")
    valid = {"streamable-http", "sse", "stdio"}
    if transport not in valid:
        print(
            f"Invalid MCP_TRANSPORT '{CONFIG.transport}'. Use one of: "
            "streamable-http, sse, stdio",
            file=sys.stderr,
        )
        sys.exit(2)
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
