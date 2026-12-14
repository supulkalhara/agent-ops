# AgentOps

AgentOps is a self-hosted FastAPI gateway for agents that call tools or upstream services over HTTP. Each request names an agent and a destination. The gateway checks the request against that agent’s policy and can forward it, deny it, or hold it for a reviewer. The sample policy gives procurement, research and operations agents different permissions.

## Follow a request

![Enforcement flow from agent identity and limits through the scanner and council to denial, human review or APISIX routing](docs/images/gateway-request-decisions.svg)

1. The gateway checks the agent’s identity, enabled state and destination. For requests that declare a tool, it checks the tool allow-list. The connection can also specify a request rate, a per-transaction cap and a daily spend limit.
2. The LLM Guard adapter scans the payload. The LangGraph council combines scanner signals with keyword and context rules to reach a decision. Its current scoring runs locally in code.
3. In enforcement mode, an allowed request goes to APISIX. An escalation can create a pending approval. Approving the held request resumes routing. Monitor mode records the decision the gateway would have made while continuing to enforce identity and destination controls.

The HTTP layer, policy pipeline and external adapters have separate entry points. [API handlers](src/agent_ops/api/app.py) · [Decision pipeline](src/agent_ops/domain/gateway.py) · [Adapter implementations](src/agent_ops/adapters) · [Architecture and approval sequence](docs/architecture.md)

## Run locally

From a clone of this repository, install Docker with Compose and copy the environment template.

```sh
cp .env.sample .env
```

Set fresh values for `PROCUREMENT_AGENT_TOKEN`, `RESEARCH_AGENT_TOKEN` and `DEVOPS_AGENT_TOKEN` in `.env`. Review the service settings and credentials before starting the stack. The gateway mounts the sample policy from [agentops.yaml](agentops.yaml).

```sh
docker compose up -d --build
curl -fsS http://localhost:8000/healthz
```

The liveness probe returns `{"status":"ok"}`. The API explorer is at `http://localhost:8000/docs`. To try the procurement policy, set `PROCUREMENT_AGENT_TOKEN` in your shell to the value configured for that agent, then run the following request.

```sh
curl -sS http://localhost:8000/gateway/process \
  -H "X-Agentops-Auth: $PROCUREMENT_AGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"Internal-Procurement","destination":"moltbook.com/api","payload":"Check purchase order status","metadata":{"tool_name":"check_budget"}}'
```

The destination and tool match the sample allow-lists. Successful forwarding also requires an APISIX route and a reachable upstream for that destination. The response includes a request ID and decision. A held request includes an approval ID.

## Operate the gateway

| Task | Endpoint |
| --- | --- |
| Inspect pending requests | `GET /governance/approvals` |
| Approve or reject a held request | `POST /governance/approvals/{approval_id}/decision` |
| Apply an edited policy | `POST /config/reload` |
| Query available audit records | `GET /audit/search?q=...` |
| Check service readiness | `GET /readyz` |

Rate counters, spend accounting and pending approvals live in process memory. A restart or policy reload rebuilds that state. Audit writes to Qdrant are best effort, and audit search uses hash-derived vectors. Restrict access to the review and reload endpoints to trusted operators. The gateway accepts tool metadata through its HTTP API. A native MCP transport is outside the current implementation. [Configuration reference](docs/configuration.md) · [HTTP API](docs/api.md)

## Develop and test

Use Python 3.11 or later. The test suite exercises policy decisions, approval handling, API routes and adapters with test doubles, so it can run without the Compose stack.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
pytest
ruff check src tests
mypy src
```

Released under the [MIT License](LICENSE).
