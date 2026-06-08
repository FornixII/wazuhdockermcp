"""MITRE ATT&CK reference tools (Wazuh server API)."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhServerClient
from ..common import ResponseFormat, handle_error, render

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")


class MitreInput(BaseModel):
    model_config = _STRICT
    search: Optional[str] = Field(
        default=None, description="Free-text search (name, description, external ID)"
    )
    query: Optional[str] = Field(
        default=None, description="Wazuh query filter, e.g. \"external_id=T1059\""
    )
    limit: int = Field(default=25, ge=1, le=200)
    offset: int = Field(default=0, ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


def _make_tool(mcp: FastMCP, server: WazuhServerClient, name: str, path: str, title: str, desc: str):
    @mcp.tool(
        name=name,
        annotations={
            "title": title,
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def _tool(params: MitreInput) -> str:
        try:
            payload = await server.request(
                "GET",
                path,
                params={
                    "search": params.search,
                    "q": params.query,
                    "limit": params.limit,
                    "offset": params.offset,
                },
            )
            return render(payload, params.response_format, title, params.offset)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    _tool.__doc__ = desc
    return _tool


def register(mcp: FastMCP, server: WazuhServerClient) -> None:
    _make_tool(
        mcp, server, "wazuh_mitre_techniques", "/mitre/techniques", "MITRE techniques",
        "Search the MITRE ATT&CK techniques catalog stored in Wazuh (e.g. find T1059 "
        "Command and Scripting Interpreter). Returns id, external_id, name, tactics, description.",
    )
    _make_tool(
        mcp, server, "wazuh_mitre_tactics", "/mitre/tactics", "MITRE tactics",
        "List/search MITRE ATT&CK tactics (the high-level adversary goals such as "
        "Execution, Persistence, Privilege Escalation).",
    )
    _make_tool(
        mcp, server, "wazuh_mitre_groups", "/mitre/groups", "MITRE groups",
        "Search MITRE ATT&CK threat groups (APTs) and their associated techniques.",
    )
    _make_tool(
        mcp, server, "wazuh_mitre_mitigations", "/mitre/mitigations", "MITRE mitigations",
        "Search MITRE ATT&CK mitigations — recommended defenses mapped to techniques.",
    )
    _make_tool(
        mcp, server, "wazuh_mitre_software", "/mitre/software", "MITRE software",
        "Search MITRE ATT&CK software/malware entries and the techniques they use.",
    )
