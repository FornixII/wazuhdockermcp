"""HTTP clients for the Wazuh server API and the Wazuh indexer (OpenSearch).

WazuhServerClient handles JWT authentication, token caching, and transparent
re-authentication on expiry. WazuhIndexerClient performs OpenSearch `_search`
queries with basic auth. Both reuse a persistent httpx.AsyncClient.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import httpx

from .common import WazuhError
from .config import Config


class WazuhServerClient:
    """Client for the Wazuh management API (default port 55000)."""

    def __init__(self, config: Config) -> None:
        self._cfg = config
        self._token: Optional[str] = None
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            base_url=config.api_url,
            verify=config.verify_ssl,
            timeout=config.http_timeout,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _authenticate(self) -> str:
        """POST /security/user/authenticate with basic auth, cache the JWT."""
        if not self._cfg.api_password:
            raise WazuhError(
                "WAZUH_API_PASSWORD is not set. Configure Wazuh API credentials."
            )
        resp = await self._client.post(
            "/security/user/authenticate",
            auth=(self._cfg.api_user, self._cfg.api_password),
        )
        resp.raise_for_status()
        token = resp.json().get("data", {}).get("token")
        if not token:
            raise WazuhError("Authentication succeeded but no token was returned.")
        self._token = token
        return token

    async def _ensure_token(self) -> str:
        async with self._lock:
            if self._token is None:
                await self._authenticate()
            return self._token  # type: ignore[return-value]

    async def request(
        self,
        method: str,
        endpoint: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict:
        """Make an authenticated request, refreshing the token once on 401."""
        token = await self._ensure_token()
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}

        async def _do(tok: str) -> httpx.Response:
            return await self._client.request(
                method,
                endpoint,
                params=clean_params,
                json=json_body,
                headers={"Authorization": f"Bearer {tok}"},
            )

        resp = await _do(token)
        if resp.status_code == 401:
            async with self._lock:
                await self._authenticate()
                token = self._token  # type: ignore[assignment]
            resp = await _do(token)
        resp.raise_for_status()
        return resp.json()


class WazuhIndexerClient:
    """Client for the Wazuh indexer / OpenSearch (default port 9200)."""

    def __init__(self, config: Config) -> None:
        self._cfg = config
        self._client = httpx.AsyncClient(
            base_url=config.indexer_url,
            verify=config.indexer_verify_ssl,
            timeout=config.http_timeout,
            auth=(config.indexer_user, config.indexer_password),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def search(self, index: str, body: dict[str, Any]) -> dict:
        """Run an OpenSearch _search query against the given index pattern."""
        if not self._cfg.indexer_password:
            raise WazuhError(
                "WAZUH_INDEXER_PASSWORD is not set. Configure indexer credentials "
                "or set WAZUH_INDEXER_ENABLED=false."
            )
        resp = await self._client.post(
            f"/{index}/_search",
            json=body,
            params={"ignore_unavailable": "true"},
        )
        resp.raise_for_status()
        return resp.json()
