"""Smoke tests: the server imports and registers the expected tools.

These do not require a live Wazuh instance. Run with: python -m pytest -q
(or simply `python tests/test_smoke.py`).
"""

import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

# Minimal env so Config loads cleanly.
os.environ.setdefault("WAZUH_API_PASSWORD", "test")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "test")
os.environ.setdefault("MCP_TRANSPORT", "stdio")

from wazuh_mcp import server  # noqa: E402

EXPECTED = {
    "wazuh_list_agents",
    "wazuh_get_agent",
    "wazuh_get_agents_summary",
    "wazuh_restart_agents",
    "wazuh_delete_agents",
    "wazuh_list_groups",
    "wazuh_get_cluster_healthcheck",
    "wazuh_get_manager_info",
    "wazuh_mitre_techniques",
    "wazuh_get_tasks_status",
    "wazuh_whoami",
    "wazuh_search_alerts",
    "wazuh_alert_summary",
    "wazuh_search_vulnerabilities",
    "wazuh_vulnerability_summary",
}


def _registered_tool_names() -> set[str]:
    tools = asyncio.get_event_loop().run_until_complete(server.mcp.list_tools())
    return {t.name for t in tools}


def test_expected_tools_registered() -> None:
    names = _registered_tool_names()
    missing = EXPECTED - names
    assert not missing, f"Missing tools: {sorted(missing)}"
    print(f"OK: {len(names)} tools registered, all expected tools present.")


if __name__ == "__main__":
    test_expected_tools_registered()
