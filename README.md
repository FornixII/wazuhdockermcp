# Wazuh MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that gives an
LLM agent monitoring **and** management access to a Wazuh deployment. It talks to
two backends:

- **Wazuh server API** (port `55000`) — agents, groups, cluster/manager health,
  MITRE ATT&CK reference, background tasks, and RBAC users/roles.
- **Wazuh indexer / OpenSearch** (port `9200`) — security alerts and the
  vulnerability inventory. In Wazuh 5.x this telemetry lives in the indexer, not
  the server API, so both connections are needed for full coverage.

The server is packaged for Docker and serves the MCP **streamable HTTP**
transport by default (stdio and SSE are also supported).

## Tools

### Agents (server API)
`wazuh_list_agents`, `wazuh_get_agent`, `wazuh_get_agents_summary`,
`wazuh_get_agents_os_summary`, `wazuh_get_outdated_agents`,
`wazuh_get_agent_config`, `wazuh_restart_agents`, `wazuh_reconnect_agents`,
`wazuh_add_agent`, `wazuh_delete_agents`, `wazuh_assign_agent_to_group`,
`wazuh_remove_agent_from_group`, `wazuh_upgrade_agents`, `wazuh_get_upgrade_result`

### Groups (server API)
`wazuh_list_groups`, `wazuh_get_agents_in_group`, `wazuh_get_group_config`,
`wazuh_get_group_files`, `wazuh_create_group`, `wazuh_delete_groups`

### Cluster / manager (server API)
`wazuh_get_cluster_status`, `wazuh_get_cluster_healthcheck`,
`wazuh_get_cluster_nodes`, `wazuh_get_manager_info`, `wazuh_get_node_logs`,
`wazuh_get_node_logs_summary`

### MITRE ATT&CK (server API)
`wazuh_mitre_techniques`, `wazuh_mitre_tactics`, `wazuh_mitre_groups`,
`wazuh_mitre_mitigations`, `wazuh_mitre_software`

### Tasks, overview & RBAC (server API)
`wazuh_get_tasks_status`, `wazuh_get_overview`, `wazuh_whoami`,
`wazuh_list_rbac_users`, `wazuh_list_rbac_roles`

### Alerts & vulnerabilities (indexer)
`wazuh_search_alerts`, `wazuh_alert_summary`, `wazuh_search_vulnerabilities`,
`wazuh_vulnerability_summary`

Read-only tools are annotated `readOnlyHint`; state-changing tools
(`restart`, `delete`, `upgrade`, `add`, group assignment, `create`) are annotated
accordingly so clients can gate them.

## Configuration

All settings come from environment variables. Copy `.env.example` to `.env` and
fill in real values:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WAZUH_API_URL` | `https://localhost:55000` | Server API base URL |
| `WAZUH_API_USER` | `wazuh-wui` | API user |
| `WAZUH_API_PASSWORD` | — | API password (required) |
| `WAZUH_VERIFY_SSL` | `false` | Verify manager TLS cert |
| `WAZUH_INDEXER_ENABLED` | `true` | Enable alert/vuln tools |
| `WAZUH_INDEXER_URL` | `https://localhost:9200` | Indexer base URL |
| `WAZUH_INDEXER_USER` | `admin` | Indexer user |
| `WAZUH_INDEXER_PASSWORD` | — | Indexer password |
| `WAZUH_INDEXER_VERIFY_SSL` | `false` | Verify indexer TLS cert |
| `WAZUH_ALERTS_INDEX` | `wazuh-alerts-*` | Alerts index pattern |
| `WAZUH_VULN_INDEX` | `wazuh-states-vulnerabilities-*` | Vulnerability index pattern |
| `HTTP_TIMEOUT` | `30` | Per-request timeout (s) |
| `MCP_TRANSPORT` | `streamable-http` | `streamable-http`, `sse`, or `stdio` |
| `MCP_HOST` | `0.0.0.0` | Bind address |
| `MCP_PORT` | `8000` | Bind port |

## Run with Docker

```bash
cp .env.example .env        # then edit .env
docker compose up --build
```

The MCP endpoint is served at `http://localhost:8000/mcp`.

If Wazuh runs in another Docker Compose project on the same host, either attach
this container to the Wazuh network (see the commented `networks:` block in
`docker-compose.yml`) or set `WAZUH_API_URL` / `WAZUH_INDEXER_URL` to addresses
the container can reach (e.g. `https://host.docker.internal:55000`).

## Connect a client

Point an MCP client at the streamable-HTTP URL. Example client config:

```json
{
  "mcpServers": {
    "wazuh": {
      "type": "http",
      "url": "http://localhost:8000/mcp"
    }
  }
}
```

For a local stdio integration instead, run with `MCP_TRANSPORT=stdio`.

## Local development

```bash
pip install -r requirements.txt
pip install -e .
export WAZUH_API_URL=https://localhost:55000
export WAZUH_API_PASSWORD=...        # plus indexer vars
python -m wazuh_mcp.server           # or: wazuh-mcp
```

Inspect the tools interactively:

```bash
npx @modelcontextprotocol/inspector
```

## Notes & compatibility

- Built against the **Wazuh 5.0** API surface. Endpoints used (agents, groups,
  cluster, mitre, security, tasks, overview) are stable in recent 4.x releases
  too, so most tools also work against Wazuh 4.8/4.9 managers.
- Vulnerability records use the Wazuh 5.x indexer schema
  (`vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`,
  `package.*`). Adjust `_VULN_SOURCE` in `tools/indexer.py` if your mappings differ.
- The server authenticates to the API with basic auth, caches the JWT, and
  transparently re-authenticates on token expiry (HTTP 401).
