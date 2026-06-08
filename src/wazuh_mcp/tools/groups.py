"""Agent group management tools (Wazuh server API)."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhServerClient
from ..common import ResponseFormat, handle_error, render, to_json

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")


class ListGroupsInput(BaseModel):
    model_config = _STRICT
    search: Optional[str] = Field(default=None, description="Free-text search across group fields")
    sort: Optional[str] = Field(default=None, description="Sort field, e.g. '+name'")
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class GroupAgentsInput(BaseModel):
    model_config = _STRICT
    group_id: str = Field(..., description="Group name")
    status: Optional[str] = Field(default=None, description="Filter agents by status")
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class GroupNameInput(BaseModel):
    model_config = _STRICT
    group_id: str = Field(..., min_length=1, description="Group name")
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class DeleteGroupsInput(BaseModel):
    model_config = _STRICT
    group_ids: list[str] = Field(..., min_length=1, description="Group names to delete")
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


def register(mcp: FastMCP, server: WazuhServerClient) -> None:
    @mcp.tool(
        name="wazuh_list_groups",
        annotations={
            "title": "List agent groups",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_list_groups(params: ListGroupsInput) -> str:
        """List agent groups with member counts and configuration checksums."""
        try:
            payload = await server.request(
                "GET",
                "/groups",
                params={
                    "search": params.search,
                    "sort": params.sort,
                    "limit": params.limit,
                    "offset": params.offset,
                },
            )
            return render(payload, params.response_format, "Agent groups", params.offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_agents_in_group",
        annotations={
            "title": "List agents in a group",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_agents_in_group(params: GroupAgentsInput) -> str:
        """List all agents that belong to a specific group."""
        try:
            payload = await server.request(
                "GET",
                f"/groups/{params.group_id}/agents",
                params={"status": params.status, "limit": params.limit, "offset": params.offset},
            )
            return render(
                payload, params.response_format, f"Agents in group '{params.group_id}'", params.offset
            )
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_group_config",
        annotations={
            "title": "Get group configuration",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_group_config(params: GroupNameInput) -> str:
        """Get the shared agent.conf configuration applied to a group."""
        try:
            payload = await server.request("GET", f"/groups/{params.group_id}/configuration")
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_group_files",
        annotations={
            "title": "List group files",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_group_files(params: GroupNameInput) -> str:
        """List the files (agent.conf, merged.mg, rcl, etc.) stored for a group."""
        try:
            payload = await server.request("GET", f"/groups/{params.group_id}/files")
            return render(payload, ResponseFormat.JSON, f"Files in group '{params.group_id}'")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_create_group",
        annotations={
            "title": "Create agent group",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_create_group(params: GroupNameInput) -> str:
        """Create a new (empty) agent group."""
        try:
            payload = await server.request(
                "POST", "/groups", json_body={"group_id": params.group_id}
            )
            return to_json(payload.get("data", payload) or payload)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_delete_groups",
        annotations={
            "title": "Delete agent groups",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_delete_groups(params: DeleteGroupsInput) -> str:
        """Delete agent groups. Destructive — member agents revert to the default group."""
        try:
            payload = await server.request(
                "DELETE", "/groups", params={"groups_list": ",".join(params.group_ids)}
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)
