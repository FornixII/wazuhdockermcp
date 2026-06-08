"""Tasks, overview, and security/RBAC tools (Wazuh server API)."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhServerClient
from ..common import ResponseFormat, handle_error, render, to_json

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")


class TasksInput(BaseModel):
    model_config = _STRICT
    agents_list: Optional[list[str]] = Field(
        default=None, description="Filter by agent IDs, e.g. ['001','002']"
    )
    status: Optional[str] = Field(
        default=None, description="Filter by task status: Pending, In progress, Done, Failed"
    )
    command: Optional[str] = Field(default=None, description="Filter by command, e.g. 'upgrade'")
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


def register(mcp: FastMCP, server: WazuhServerClient) -> None:
    @mcp.tool(
        name="wazuh_get_tasks_status",
        annotations={
            "title": "Get task status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_tasks_status(params: TasksInput) -> str:
        """List background tasks (e.g. agent upgrades) and their current status.

        Use after triggering an upgrade to confirm whether it is Pending, In progress,
        Done, or Failed for each agent.
        """
        try:
            payload = await server.request(
                "GET",
                "/tasks/status",
                params={
                    "agents_list": ",".join(params.agents_list) if params.agents_list else None,
                    "status": params.status,
                    "command": params.command,
                    "limit": params.limit,
                    "offset": params.offset,
                },
            )
            return render(payload, params.response_format, "Tasks", params.offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_overview",
        annotations={
            "title": "Agents overview",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_overview(response_format: ResponseFormat = ResponseFormat.JSON) -> str:
        """High-level dashboard summary: agent counts by status, OS, group, and version.

        A single call that returns the kind of overview shown on the Wazuh dashboard
        home page — good starting point for "how is my deployment doing?".
        """
        try:
            payload = await server.request("GET", "/overview/agents")
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_whoami",
        annotations={
            "title": "Current API user",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_whoami(response_format: ResponseFormat = ResponseFormat.JSON) -> str:
        """Show the authenticated API user and their RBAC roles — useful to verify access."""
        try:
            payload = await server.request("GET", "/security/users/me")
            return render(payload, response_format, "Current user")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_list_rbac_users",
        annotations={
            "title": "List API users",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_list_rbac_users(
        limit: int = 50, offset: int = 0, response_format: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """List Wazuh API (RBAC) users and the roles assigned to each."""
        try:
            payload = await server.request(
                "GET", "/security/users", params={"limit": limit, "offset": offset}
            )
            return render(payload, response_format, "API users", offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_list_rbac_roles",
        annotations={
            "title": "List RBAC roles",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_list_rbac_roles(
        limit: int = 50, offset: int = 0, response_format: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """List RBAC roles defined on the manager and their linked policies/rules."""
        try:
            payload = await server.request(
                "GET", "/security/roles", params={"limit": limit, "offset": offset}
            )
            return render(payload, response_format, "RBAC roles", offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)
