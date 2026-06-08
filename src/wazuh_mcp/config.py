"""Runtime configuration for the Wazuh MCP server.

All settings are read from environment variables so the server can be
configured entirely through Docker / docker-compose without code changes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _str(name: str, default: str) -> str:
    raw = os.getenv(name)
    return raw.strip() if raw is not None and raw.strip() else default


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    try:
        return int(raw) if raw is not None and raw.strip() else default
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    """Immutable configuration snapshot loaded from the environment."""

    # Wazuh server API (port 55000)
    api_url: str
    api_user: str
    api_password: str
    verify_ssl: bool

    # Wazuh indexer / OpenSearch (port 9200)
    indexer_enabled: bool
    indexer_url: str
    indexer_user: str
    indexer_password: str
    indexer_verify_ssl: bool
    alerts_index: str
    vuln_index: str

    # HTTP
    http_timeout: float

    # MCP transport
    transport: str
    host: str
    port: int

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            api_url=_str("WAZUH_API_URL", "https://localhost:55000").rstrip("/"),
            api_user=_str("WAZUH_API_USER", "wazuh-wui"),
            api_password=_str("WAZUH_API_PASSWORD", ""),
            verify_ssl=_bool("WAZUH_VERIFY_SSL", False),
            indexer_enabled=_bool("WAZUH_INDEXER_ENABLED", True),
            indexer_url=_str("WAZUH_INDEXER_URL", "https://localhost:9200").rstrip("/"),
            indexer_user=_str("WAZUH_INDEXER_USER", "admin"),
            indexer_password=_str("WAZUH_INDEXER_PASSWORD", ""),
            indexer_verify_ssl=_bool("WAZUH_INDEXER_VERIFY_SSL", False),
            alerts_index=_str("WAZUH_ALERTS_INDEX", "wazuh-alerts-*"),
            vuln_index=_str("WAZUH_VULN_INDEX", "wazuh-states-vulnerabilities-*"),
            http_timeout=float(_int("HTTP_TIMEOUT", 30)),
            transport=_str("MCP_TRANSPORT", "streamable-http"),
            host=_str("MCP_HOST", "0.0.0.0"),
            port=_int("MCP_PORT", 8000),
        )
