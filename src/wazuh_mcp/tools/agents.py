"""Agent management tools (Wazuh server API)."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhServerClient
from ..common import ResponseFormat, handle_error, render, to_json

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")


class ListAgentsInput(BaseModel):
    model_config = _STRICT
    status: Optional[str] = Field(
        default=None,
        description="Filter by status, comma-separated: active, disconnected, pending, never_connected",
    )
    name: Optional[str] = Field(default=None, description="Filter by agent name")
    ip: Optional[str] = Field(default=None, description="Filter by agent IP address")
    group: Optional[str] = Field(default=None, description="Filter by group name")
    os_platform: Optional[str] = Field(
        default=None, description="Filter by OS platform, e.g. 'ubuntu', 'windows', 'centos'"
    )
    version: Optional[str] = Field(default=None, description="Filter by agent version, e.g. 'Wazuh v4.9.0'")
    search: Optional[str] = Field(default=None, description="Free-text search across fields")
    query: Optional[str] = Field(
        default=None,
        description="Wazuh query language filter, e.g. 'status=active;os.platform=ubuntu'",
    )
    sort: Optional[str] = Field(
        default=None, description="Sort fields, e.g. '-dateAdd' (desc) or '+name' (asc)"
    )
    limit: int = Field(default=50, ge=1, le=500, description="Max agents to return")
    offset: int = Field(default=0, ge=0, description="Pagination offset")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class GetAgentInput(BaseModel):
    model_config = _STRICT
    agent_id: str = Field(..., description="Agent ID, zero-padded 3+ digits, e.g. '001'")
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class AgentIdsInput(BaseModel):
    model_config = _STRICT
    agent_ids: list[str] = Field(
        ..., min_length=1, description="List of agent IDs, e.g. ['001','002']"
    )
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class AddAgentInput(BaseModel):
    model_config = _STRICT
    name: str = Field(..., min_length=1, max_length=128, description="New agent name")
    ip: Optional[str] = Field(
        default=None,
        description="Agent IP or 'any'. If omitted, the manager uses the source IP.",
    )
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class GroupAssignInput(BaseModel):
    model_config = _STRICT
    agent_id: str = Field(..., description="Agent ID, e.g. '001'")
    group_id: str = Field(..., description="Group name to assign/remove")
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class UpgradeAgentsInput(BaseModel):
    model_config = _STRICT
    agent_ids: list[str] = Field(..., min_length=1, description="Agent IDs to upgrade")
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


class AgentConfigInput(BaseModel):
    model_config = _STRICT
    agent_id: str = Field(..., description="Agent ID, e.g. '001'")
    component: str = Field(
        ..., description="Component, e.g. 'agent', 'syscheck', 'logcollector', 'wmodules'"
    )
    configuration: str = Field(
        ..., description="Configuration section, e.g. 'client', 'syscheck', 'wmodules'"
    )
    response_format: ResponseFormat = Field(default=ResponseFormat.JSON)


def _padding(fmt: ResponseFormat, payload: dict, offset: int, title: str) -> str:
    return render(payload, fmt, title, offset)


def register(mcp: FastMCP, server: WazuhServerClient) -> None:
    @mcp.tool(
        name="wazuh_list_agents",
        annotations={
            "title": "List Wazuh agents",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_list_agents(params: ListAgentsInput) -> str:
        """List and filter Wazuh agents registered on the manager.

        Use this to inventory endpoints, find disconnected/never-connected agents,
        filter by OS, group, version, or IP, and page through large fleets.

        Returns a paginated object: {total, count, offset, has_more, next_offset,
        items:[{id, name, ip, status, os, version, group, lastKeepAlive, ...}]}.
        """
        try:
            payload = await server.request(
                "GET",
                "/agents",
                params={
                    "status": params.status,
                    "name": params.name,
                    "ip": params.ip,
                    "group": params.group,
                    "os.platform": params.os_platform,
                    "version": params.version,
                    "search": params.search,
                    "q": params.query,
                    "sort": params.sort,
                    "limit": params.limit,
                    "offset": params.offset,
                },
            )
            return _padding(params.response_format, payload, params.offset, "Wazuh Agents")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_agent",
        annotations={
            "title": "Get a Wazuh agent",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_agent(params: GetAgentInput) -> str:
        """Get full detail for a single agent by ID (OS, status, group, version, keepalive)."""
        try:
            payload = await server.request(
                "GET", "/agents", params={"agents_list": params.agent_id}
            )
            return render(payload, params.response_format, f"Agent {params.agent_id}")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_agents_summary",
        annotations={
            "title": "Agent status summary",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_agents_summary(
        response_format: ResponseFormat = ResponseFormat.JSON,
    ) -> str:
        """Counts of agents by connection status and configuration sync status.

        Returns aggregate counts (active, disconnected, pending, never_connected,
        total) — the fastest way to gauge overall fleet health.
        """
        try:
            payload = await server.request("GET", "/agents/summary/status")
            data = payload.get("data", {})
            if response_format == ResponseFormat.JSON:
                return to_json(data)
            return "# Agent status summary\n\n" + to_json(data)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_agents_os_summary",
        annotations={
            "title": "Agent OS summary",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_agents_os_summary(
        response_format: ResponseFormat = ResponseFormat.JSON,
    ) -> str:
        """List the distinct operating systems present across the agent fleet."""
        try:
            payload = await server.request("GET", "/agents/summary/os")
            return render(payload, response_format, "Agent OS summary")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_outdated_agents",
        annotations={
            "title": "List outdated agents",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_outdated_agents(
        limit: int = 50, offset: int = 0, response_format: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """List agents running a version older than the manager (upgrade candidates)."""
        try:
            payload = await server.request(
                "GET", "/agents/outdated", params={"limit": limit, "offset": offset}
            )
            return render(payload, response_format, "Outdated agents", offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_agent_config",
        annotations={
            "title": "Get agent active configuration",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_agent_config(params: AgentConfigInput) -> str:
        """Read an agent's currently-loaded (active) configuration for a component.

        Reflects what the agent actually has in memory, useful for verifying that
        a pushed group/shared configuration took effect.
        """
        try:
            payload = await server.request(
                "GET",
                f"/agents/{params.agent_id}/config/{params.component}/{params.configuration}",
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_restart_agents",
        annotations={
            "title": "Restart Wazuh agents",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_restart_agents(params: AgentIdsInput) -> str:
        """Restart one or more agents by ID. Management action; agents reconnect after restart."""
        try:
            payload = await server.request(
                "PUT", "/agents/restart", params={"agents_list": ",".join(params.agent_ids)}
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_reconnect_agents",
        annotations={
            "title": "Reconnect Wazuh agents",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_reconnect_agents(params: AgentIdsInput) -> str:
        """Force agents to reconnect to the manager (re-negotiate the session)."""
        try:
            payload = await server.request(
                "PUT", "/agents/reconnect", params={"agents_list": ",".join(params.agent_ids)}
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_add_agent",
        annotations={
            "title": "Register a new agent",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_add_agent(params: AddAgentInput) -> str:
        """Register a new agent and return its ID and key for enrollment."""
        try:
            body: dict = {"name": params.name}
            if params.ip:
                body["ip"] = params.ip
            payload = await server.request("POST", "/agents", json_body=body)
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_delete_agents",
        annotations={
            "title": "Delete Wazuh agents",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_delete_agents(params: AgentIdsInput) -> str:
        """Permanently remove agents from the manager. Destructive — agents must re-enroll.

        Only the listed agent IDs are removed; status filter is fixed to 'all'.
        """
        try:
            payload = await server.request(
                "DELETE",
                "/agents",
                params={
                    "agents_list": ",".join(params.agent_ids),
                    "status": "all",
                    "older_than": "0s",
                },
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_assign_agent_to_group",
        annotations={
            "title": "Assign agent to group",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_assign_agent_to_group(params: GroupAssignInput) -> str:
        """Add an agent to a group so it receives that group's shared configuration."""
        try:
            payload = await server.request(
                "PUT", f"/agents/{params.agent_id}/group/{params.group_id}"
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_remove_agent_from_group",
        annotations={
            "title": "Remove agent from group",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_remove_agent_from_group(params: GroupAssignInput) -> str:
        """Remove an agent from a group (it stops receiving that group's config)."""
        try:
            payload = await server.request(
                "DELETE", f"/agents/{params.agent_id}/group/{params.group_id}"
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_upgrade_agents",
        annotations={
            "title": "Upgrade Wazuh agents",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    )
    async def wazuh_upgrade_agents(params: UpgradeAgentsInput) -> str:
        """Trigger a WPK upgrade for agents to the latest available version.

        Returns task IDs; poll wazuh_get_tasks_status or wazuh_get_upgrade_result
        to track completion.
        """
        try:
            payload = await server.request(
                "PUT", "/agents/upgrade", params={"agents_list": ",".join(params.agent_ids)}
            )
            return to_json(payload.get("data", payload))
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_get_upgrade_result",
        annotations={
            "title": "Get agent upgrade result",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_get_upgrade_result(params: AgentIdsInput) -> str:
        """Check the result/status of previously triggered agent upgrades."""
        try:
            payload = await server.request(
                "GET", "/agents/upgrade_result", params={"agents_list": ",".join(params.agent_ids)}
            )
            return render(payload, params.response_format, "Agent upgrade results")
        except Exception as e:  # noqa: BLE001
            return handle_error(e)
