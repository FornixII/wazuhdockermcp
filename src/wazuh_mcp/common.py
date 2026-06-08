"""Shared utilities: response formats, error handling, and formatting helpers."""

from __future__ import annotations

import json
from enum import Enum
from typing import Any

import httpx


class ResponseFormat(str, Enum):
    """Output format for tool responses."""

    MARKDOWN = "markdown"
    JSON = "json"


class WazuhError(Exception):
    """Raised for Wazuh-specific failures with an actionable message."""


def to_json(data: Any) -> str:
    """Serialize to pretty JSON, falling back to str() for odd types."""
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def handle_error(e: Exception) -> str:
    """Map exceptions to clear, actionable error strings for the agent."""
    if isinstance(e, WazuhError):
        return f"Error: {e}"
    if isinstance(e, httpx.HTTPStatusError):
        status = e.response.status_code
        # Wazuh embeds a useful message in the JSON body; surface it.
        detail = ""
        try:
            body = e.response.json()
            detail = body.get("detail") or body.get("message") or ""
            if not detail and isinstance(body.get("data"), dict):
                failed = body["data"].get("failed_items")
                if failed:
                    detail = to_json(failed)
        except Exception:
            detail = (e.response.text or "")[:500]
        if status in (401, 403):
            return (
                f"Error: Authentication/authorization failed (HTTP {status}). "
                f"Check the configured credentials and RBAC permissions. {detail}".strip()
            )
        if status == 404:
            return f"Error: Resource not found (HTTP 404). Verify the ID/name. {detail}".strip()
        if status == 429:
            return "Error: Rate limit exceeded (HTTP 429). Wait and retry."
        return f"Error: Wazuh request failed with HTTP {status}. {detail}".strip()
    if isinstance(e, httpx.ConnectError):
        return (
            "Error: Could not connect to Wazuh. Check the URL, that the service is "
            "running, and network/firewall access."
        )
    if isinstance(e, httpx.TimeoutException):
        return "Error: Request to Wazuh timed out. Try again or narrow the query."
    return f"Error: Unexpected {type(e).__name__}: {e}"


def affected_items(payload: dict) -> list[dict]:
    """Extract the affected_items list from a standard Wazuh API response."""
    data = payload.get("data", {})
    if isinstance(data, dict):
        return data.get("affected_items", []) or []
    return []


def total_affected(payload: dict) -> int:
    data = payload.get("data", {})
    if isinstance(data, dict):
        return int(data.get("total_affected_items", 0) or 0)
    return 0


def paginated_response(payload: dict, offset: int) -> dict:
    """Build a uniform paginated dict from a Wazuh API response."""
    items = affected_items(payload)
    total = total_affected(payload)
    data = payload.get("data", {})
    failed = data.get("failed_items", []) if isinstance(data, dict) else []
    count = len(items)
    return {
        "total": total,
        "count": count,
        "offset": offset,
        "has_more": total > offset + count,
        "next_offset": (offset + count) if total > offset + count else None,
        "failed_items": failed,
        "items": items,
    }


def render(payload: dict, fmt: ResponseFormat, title: str, offset: int = 0) -> str:
    """Render a Wazuh API response as JSON or compact markdown."""
    result = paginated_response(payload, offset)
    if fmt == ResponseFormat.JSON:
        return to_json(result)

    lines = [f"# {title}", ""]
    lines.append(
        f"Total: {result['total']} | Showing: {result['count']} | "
        f"Offset: {result['offset']}"
        + (f" | next_offset: {result['next_offset']}" if result["has_more"] else "")
    )
    if result["failed_items"]:
        lines.append(f"\n**Failed items:** {to_json(result['failed_items'])}")
    lines.append("")
    if not result["items"]:
        lines.append("_No items._")
        return "\n".join(lines)
    for i, item in enumerate(result["items"], 1):
        lines.append(f"## {i}.")
        for k, v in item.items():
            if v in (None, "", [], {}):
                continue
            if isinstance(v, (dict, list)):
                v = to_json(v)
            lines.append(f"- **{k}**: {v}")
        lines.append("")
    return "\n".join(lines)
