"""Cluster / manager monitoring tools (Wazuh server API)."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhServerClient
from ..common import ResponseFormat, handle_error, render, to_json

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")


class NodeLogsInput(BaseModel):
    model_config = _STRICT
    node_id: str = Field(..., description="Cluster node name (see wazuh_get_cluster_nodes)")
    level: Optional[str] = Field(
        default=None, description="Filter by level: debug, info, warning, error, critical"
    )
    tag: Optional[str] = Field(
        default=None, description="Filter by daemon/tag, e.g. 'wazuh-modulesd', 'wazuh-remoted'"
    )
    search: Optional[str] = Field(default=None, description="Free-text search in log messages")
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


def register(mcp: FastMCP, server: WazuhServerClient) -> None:
    @mcp.tool(
        name="wazuh_get_cluster_status",
        annotations={
            "title": "Cluster status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_cluster_status(
        response_format: ResponseFormat = ResponseFormat.JSON,
    ) -> str:
        """Report whether clustering is enabled and running on the manager."""
        try:
            payload = await server.request("GET", "/cluster/status")
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_cluster_healthcheck",
        annotations={
            "title": "Cluster healthcheck",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_cluster_healthcheck(
        response_format: ResponseFormat = ResponseFormat.JSON,
    ) -> str:
        """Detailed per-node cluster health: sync status, last keepalive, active agents.

        Best single call to assess whether all manager nodes are healthy and in sync.
        """
        try:
            payload = await server.request("GET", "/cluster/healthcheck")
            return render(payload, response_format, "Cluster healthcheck")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_cluster_nodes",
        annotations={
            "title": "List cluster nodes",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_cluster_nodes(
        response_format: ResponseFormat = ResponseFormat.MARKDOWN,
    ) -> str:
        """List cluster nodes with their type (master/worker), IP, and version."""
        try:
            payload = await server.request("GET", "/cluster/nodes")
            return render(payload, response_format, "Cluster nodes")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_manager_info",
        annotations={
            "title": "Manager / local node info",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_manager_info(
        response_format: ResponseFormat = ResponseFormat.JSON,
    ) -> str:
        """Get the local manager node's basic info: name, type, version, install path."""
        try:
            payload = await server.request("GET", "/cluster/local/info")
            return render(payload, response_format, "Manager info")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_node_logs",
        annotations={
            "title": "Get node logs",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_node_logs(params: NodeLogsInput) -> str:
        """Read ossec.log entries from a cluster node, filterable by level, tag, and text.

        Use to investigate manager-side issues (failed connections, rule errors,
        modulesd warnings). Get node names from wazuh_get_cluster_nodes first.
        """
        try:
            payload = await server.request(
                "GET",
                f"/cluster/{params.node_id}/logs",
                params={
                    "level": params.level,
                    "tag": params.tag,
                    "search": params.search,
                    "limit": params.limit,
                    "offset": params.offset,
                },
            )
            return render(
                payload, params.response_format, f"Logs for node '{params.node_id}'", params.offset
            )
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_node_logs_summary",
        annotations={
            "title": "Node log summary",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_node_logs_summary(
        node_id: str, response_format: ResponseFormat = ResponseFormat.JSON
    ) -> str:
        """Summary counts of log entries by daemon and level for a cluster node."""
        try:
            payload = await server.request("GET", f"/cluster/{node_id}/logs/summary")
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)
