"""Alert and vulnerability tools backed by the Wazuh indexer (OpenSearch).

In Wazuh 5.x, security telemetry (alerts, vulnerability state, FIM, SCA) lives in
the indexer rather than the server API, so these tools query OpenSearch directly.
"""

from __future__ import annotations

from typing import Any, Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

from ..clients import WazuhIndexerClient
from ..common import ResponseFormat, handle_error, to_json

_STRICT = ConfigDict(str_strip_whitespace=True, extra="forbid")

# Fields returned for alerts to keep responses compact and relevant.
_ALERT_SOURCE = [
    "timestamp",
    "agent.id",
    "agent.name",
    "rule.id",
    "rule.level",
    "rule.description",
    "rule.groups",
    "rule.mitre.id",
    "rule.mitre.tactic",
    "data.srcip",
    "data.srcuser",
    "location",
    "full_log",
]

_VULN_SOURCE = [
    "agent.id",
    "agent.name",
    "vulnerability.id",
    "vulnerability.severity",
    "vulnerability.score.base",
    "vulnerability.published_at",
    "vulnerability.detected_at",
    "package.name",
    "package.version",
]


class SearchAlertsInput(BaseModel):
    model_config = _STRICT
    time_range: str = Field(
        default="now-24h",
        description="Start of the time window in OpenSearch date-math, e.g. 'now-1h', 'now-24h', 'now-7d', or an ISO timestamp",
    )
    time_to: str = Field(default="now", description="End of the window (default 'now')")
    agent_name: Optional[str] = Field(default=None, description="Filter by agent name (exact)")
    agent_id: Optional[str] = Field(default=None, description="Filter by agent ID, e.g. '001'")
    min_level: Optional[int] = Field(
        default=None, ge=0, le=16, description="Minimum rule level (severity), 0-16"
    )
    rule_id: Optional[str] = Field(default=None, description="Filter by exact rule ID")
    rule_groups: Optional[list[str]] = Field(
        default=None, description="Filter by rule groups, e.g. ['authentication_failed','sshd']"
    )
    search_text: Optional[str] = Field(
        default=None, description="Free-text match across alert fields (rule description, full_log, etc.)"
    )
    limit: int = Field(default=20, ge=1, le=200, description="Max alerts to return")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


class AlertSummaryInput(BaseModel):
    model_config = _STRICT
    time_range: str = Field(default="now-24h", description="Window start, e.g. 'now-24h'")
    time_to: str = Field(default="now", description="Window end (default 'now')")
    agent_name: Optional[str] = Field(default=None, description="Restrict to a single agent")
    min_level: Optional[int] = Field(default=None, ge=0, le=16, description="Minimum rule level")
    top: int = Field(default=10, ge=1, le=50, description="Number of buckets per aggregation")


class SearchVulnInput(BaseModel):
    model_config = _STRICT
    agent_name: Optional[str] = Field(default=None, description="Filter by agent name")
    agent_id: Optional[str] = Field(default=None, description="Filter by agent ID")
    severity: Optional[str] = Field(
        default=None, description="Filter by severity: Critical, High, Medium, Low"
    )
    cve: Optional[str] = Field(default=None, description="Filter by CVE id, e.g. 'CVE-2023-1234'")
    package: Optional[str] = Field(default=None, description="Filter by package name")
    limit: int = Field(default=25, ge=1, le=200)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN)


def _bool_filter(
    must: list[dict], term_filters: dict[str, Any], time_field: str,
    time_from: Optional[str], time_to: Optional[str], text: Optional[str]
) -> dict:
    """Assemble a bool query from term filters, an optional range, and free text."""
    filters: list[dict] = list(must)
    for field, value in term_filters.items():
        if value is None:
            continue
        if isinstance(value, list):
            filters.append({"terms": {field: value}})
        else:
            filters.append({"term": {field: value}})
    if time_from is not None:
        filters.append({"range": {time_field: {"gte": time_from, "lte": time_to or "now"}}})
    query: dict = {"bool": {"filter": filters}}
    if text:
        query["bool"]["must"] = [{"query_string": {"query": text}}]
    return query


def _hits(resp: dict) -> list[dict]:
    return [h.get("_source", {}) for h in resp.get("hits", {}).get("hits", [])]


def _total(resp: dict) -> int:
    total = resp.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value", 0))
    return int(total or 0)


def register(mcp: FastMCP, indexer: WazuhIndexerClient, alerts_index: str, vuln_index: str) -> None:
    @mcp.tool(
        name="wazuh_search_alerts",
        annotations={
            "title": "Search security alerts",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_search_alerts(params: SearchAlertsInput) -> str:
        """Search Wazuh security alerts from the indexer over a time window.

        This is the primary tool for threat investigation: find brute-force attempts,
        FIM changes, policy violations, etc. Combine filters (agent, rule level/group,
        free text) with a time range.

        Returns {total, count, time_range, alerts:[{timestamp, agent, rule_id,
        rule_level, rule_description, rule_groups, mitre, srcip, location}]}, sorted
        newest first.
        """
        try:
            query = _bool_filter(
                must=[],
                term_filters={
                    "agent.name": params.agent_name,
                    "agent.id": params.agent_id,
                    "rule.id": params.rule_id,
                    "rule.groups": params.rule_groups,
                },
                time_field="timestamp",
                time_from=params.time_range,
                time_to=params.time_to,
                text=params.search_text,
            )
            if params.min_level is not None:
                query["bool"]["filter"].append(
                    {"range": {"rule.level": {"gte": params.min_level}}}
                )
            body = {
                "size": params.limit,
                "query": query,
                "sort": [{"timestamp": {"order": "desc"}}],
                "_source": _ALERT_SOURCE,
            }
            resp = await indexer.search(alerts_index, body)
            result = {
                "total": _total(resp),
                "count": len(_hits(resp)),
                "time_range": f"{params.time_range} .. {params.time_to}",
                "alerts": _hits(resp),
            }
            if params.response_format == ResponseFormat.JSON:
                return to_json(result)
            lines = [
                "# Security alerts",
                "",
                f"Window: {result['time_range']} | Matches: {result['total']} | "
                f"Showing: {result['count']}",
                "",
            ]
            if not result["alerts"]:
                lines.append("_No matching alerts._")
                return "\n".join(lines)
            for a in result["alerts"]:
                rule = a.get("rule", {})
                agent = a.get("agent", {})
                lines.append(
                    f"- **[{rule.get('level')}] {rule.get('description')}** "
                    f"(rule {rule.get('id')})"
                )
                lines.append(
                    f"  - {a.get('timestamp')} | agent {agent.get('name')} "
                    f"({agent.get('id')}) | groups: {rule.get('groups')}"
                )
            return "\n".join(lines)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_alert_summary",
        annotations={
            "title": "Summarize alerts",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_alert_summary(params: AlertSummaryInput) -> str:
        """Aggregate alerts over a window: top rules, severity levels, agents, and groups.

        Use to spot what is driving alert volume without pulling every event.
        Returns counts bucketed by rule.description, rule.level, agent.name, rule.groups.
        """
        try:
            query = _bool_filter(
                must=[],
                term_filters={"agent.name": params.agent_name},
                time_field="timestamp",
                time_from=params.time_range,
                time_to=params.time_to,
                text=None,
            )
            if params.min_level is not None:
                query["bool"]["filter"].append(
                    {"range": {"rule.level": {"gte": params.min_level}}}
                )
            body = {
                "size": 0,
                "query": query,
                "aggs": {
                    "top_rules": {"terms": {"field": "rule.description", "size": params.top}},
                    "by_level": {"terms": {"field": "rule.level", "size": 17}},
                    "top_agents": {"terms": {"field": "agent.name", "size": params.top}},
                    "top_groups": {"terms": {"field": "rule.groups", "size": params.top}},
                },
            }
            resp = await indexer.search(alerts_index, body)

            def buckets(name: str) -> list[dict]:
                return [
                    {"key": b["key"], "count": b["doc_count"]}
                    for b in resp.get("aggregations", {}).get(name, {}).get("buckets", [])
                ]

            result = {
                "time_range": f"{params.time_range} .. {params.time_to}",
                "total_alerts": _total(resp),
                "top_rules": buckets("top_rules"),
                "by_level": buckets("by_level"),
                "top_agents": buckets("top_agents"),
                "top_groups": buckets("top_groups"),
            }
            return to_json(result)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_search_vulnerabilities",
        annotations={
            "title": "Search vulnerabilities",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_search_vulnerabilities(params: SearchVulnInput) -> str:
        """Search the current vulnerability inventory (CVEs detected on agents).

        Filter by agent, severity, CVE, or package. Returns the present-state
        vulnerability records from the indexer (not historical alerts).

        Returns {total, count, vulnerabilities:[{agent, cve, severity, score,
        package, version, published}]}, sorted by CVSS base score descending.
        """
        try:
            query = _bool_filter(
                must=[],
                term_filters={
                    "agent.name": params.agent_name,
                    "agent.id": params.agent_id,
                    "vulnerability.severity": params.severity,
                    "vulnerability.id": params.cve,
                    "package.name": params.package,
                },
                time_field="vulnerability.detected_at",
                time_from=None,
                time_to=None,
                text=None,
            )
            body = {
                "size": params.limit,
                "query": query,
                "sort": [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}}],
                "_source": _VULN_SOURCE,
            }
            resp = await indexer.search(vuln_index, body)
            result = {
                "total": _total(resp),
                "count": len(_hits(resp)),
                "vulnerabilities": _hits(resp),
            }
            if params.response_format == ResponseFormat.JSON:
                return to_json(result)
            lines = [
                "# Vulnerabilities",
                "",
                f"Matches: {result['total']} | Showing: {result['count']}",
                "",
            ]
            if not result["vulnerabilities"]:
                lines.append("_No matching vulnerabilities._")
                return "\n".join(lines)
            for v in result["vulnerabilities"]:
                vuln = v.get("vulnerability", {})
                pkg = v.get("package", {})
                agent = v.get("agent", {})
                score = vuln.get("score", {})
                lines.append(
                    f"- **{vuln.get('id')}** [{vuln.get('severity')}] "
                    f"score {score.get('base') if isinstance(score, dict) else score}"
                )
                lines.append(
                    f"  - {pkg.get('name')} {pkg.get('version')} on "
                    f"{agent.get('name')} ({agent.get('id')})"
                )
            return "\n".join(lines)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)

    @mcp.tool(
        name="wazuh_vulnerability_summary",
        annotations={
            "title": "Summarize vulnerabilities",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    )
    async def wazuh_vulnerability_summary(
        agent_name: Optional[str] = None, top: int = 10
    ) -> str:
        """Aggregate the vulnerability inventory by severity, most-affected agents, and top CVEs.

        Returns counts bucketed by vulnerability.severity, agent.name, and
        vulnerability.id — a fast risk overview across the fleet or one agent.
        """
        try:
            term_filters = {"agent.name": agent_name} if agent_name else {}
            query = _bool_filter([], term_filters, "x", None, None, None)
            if not query["bool"]["filter"]:
                query = {"match_all": {}}
            body = {
                "size": 0,
                "query": query,
                "aggs": {
                    "by_severity": {"terms": {"field": "vulnerability.severity", "size": 10}},
                    "top_agents": {"terms": {"field": "agent.name", "size": top}},
                    "top_cves": {"terms": {"field": "vulnerability.id", "size": top}},
                },
            }
            resp = await indexer.search(vuln_index, body)

            def buckets(name: str) -> list[dict]:
                return [
                    {"key": b["key"], "count": b["doc_count"]}
                    for b in resp.get("aggregations", {}).get(name, {}).get("buckets", [])
                ]

            result = {
                "scope": agent_name or "all agents",
                "total": _total(resp),
                "by_severity": buckets("by_severity"),
                "top_agents": buckets("top_agents"),
                "top_cves": buckets("top_cves"),
            }
            return to_json(result)
        except Exception as e:  # noqa: BLE001
            return handle_error(e)
