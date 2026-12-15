# AgentOps

AgentOps is a self-hosted policy gateway for HTTP calls made by software agents. A procurement agent can be authorized to check a budget while a particular request still needs a human decision. AgentOps checks the caller’s permissions, evaluates the proposed action, and can retain the request until a reviewer decides whether it should reach the upstream service.

[Quickstart](#run-locally) · [Request decisions](#how-the-gateway-decides) · [Approval lifecycle](#what-a-reviewer-approves) · [Tests](#reproduce-the-approval-behavior) · [HTTP reference](docs/api.md)

![Request path through the policy gate, scanner and council to denial, human review or routing](docs/images/gateway-request-decisions.svg)

## How the gateway decides

| Stage | Evidence it uses | Effect on a request |
| --- | --- | --- |
| Connection policy | Agent credential, enabled state, destination and declared tool | Checks who may make the call and where it may go. The same identity and allow-list checks apply in monitor mode. |
| Resource limits | Recent requests for this agent, the submitted amount and the agent’s daily spend | Enforces the configured rate and spend limits. Normal enforced calls record spend after successful routing. |
| Verification and council | Scanner flags, confidence, payload and configured context rules | A LangGraph risk node and context node feed an arbiter. The current implementation uses deterministic heuristics. |
| Routing and audit | Decision, effective payload and destination | APISIX forwards allowed traffic. The API attempts to write the decision and its reasoning to Qdrant. |

The arbiter first considers policy alignment. A context violation yields a denial. For an aligned request it compares the risk score with the configured denial and escalation thresholds. A held request returns an approval ID. When human review is disabled, an escalation is denied. The sample YAML defines separate policies for procurement, research and operations agents. [Sample policy](agentops.yaml) · [Council implementation](src/agent_ops/council/validator_council.py) · [Pipeline](src/agent_ops/domain/gateway.py)

## What a reviewer approves

![Approval sequence showing when the agent receives its approval ID and when the gateway first contacts APISIX](docs/images/human-approval-sequence.svg)

An escalation stores the submitted request, its context, the scanner analysis and the council result together. The agent gets a response while the outbound call is still on hold. A reviewer lists pending items with `GET /governance/approvals` and submits a decision to `POST /governance/approvals/{approval_id}/decision`. For an approval, the stored request supplies the routing input. A rejection settles the record without forwarding it.

For example, a reviewer can attach a comment to the decision.

```json
{"action":"approve","reviewer":"procurement-review","comment":"Purchase order checked against the budget."}
```

A second decision on a settled approval returns HTTP 409. An unknown approval ID returns 404. The sample policy gives a reviewer 60 minutes and defaults to denial on timeout. Expiry is evaluated when the store is accessed. Keep the review and reload endpoints restricted to trusted operators. [Approval store](src/agent_ops/domain/approvals.py) · [Review endpoints](src/agent_ops/api/app.py)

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

## Reproduce the approval behavior

After installing the development dependencies below, run the two targeted suites. They exercise different claims about the system.

```sh
pytest tests/council/test_council.py::TestArbiter
pytest tests/domain/test_governance.py::TestHumanApprovalFlow
```

The arbiter tests exercise low, moderate and high risk, plus context misalignment. The approval tests inject an escalation. They expect the stub router to receive zero calls while a request is pending, one after approval and zero after rejection. They also check repeated review and expiry. These tests isolate decision logic from scanner availability and upstream latency. [Arbiter tests](tests/council/test_council.py) · [Approval tests](tests/domain/test_governance.py)

## Deployment boundaries

- **State belongs to one gateway process.** Rate limits use a sliding window and spend totals use a UTC calendar day. A restart or `POST /config/reload` rebuilds the in-memory counters, ledger and pending queue. Separate replicas have separate state. [Enforcement primitives](src/agent_ops/domain/enforcement.py)
- **Audit writes are best effort.** Records include a request ID, destination, decision and reasoning. Audit search uses hash-derived vectors, so a similarity score should not be interpreted as semantic evidence. [Qdrant adapter](src/agent_ops/adapters/qdrant_logger.py)
- **The integration surface is HTTP.** Tool names travel in request metadata. The Compose stack includes LiteLLM and Ollama, while the council’s shipped decision path runs its rules in Python. [Configuration reference](docs/configuration.md) · [System architecture](docs/architecture.md)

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
