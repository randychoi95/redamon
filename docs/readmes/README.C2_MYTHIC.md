# RedAmon × Mythic — C2 Integration

Give the RedAmon agent a **real Command-and-Control** back end. RedAmon already
runs genuine exploitation and Meterpreter sessions, but it has no dedicated C2.
This integration bolts a [Mythic](https://github.com/its-a-feature/Mythic) C2
onto the agent as a **post-exploitation-only MCP server**, so the agent can
enumerate live callbacks, task compromised sessions, collect loot, and build
payloads — all behind RedAmon's existing phase and approval gates.

It is **off by default**. The base stack and every test behave identically until
you turn it on with `REDAMON_C2_ENABLED=1`.

> ⚠️ **Scope.** A C2 acts on already-compromised hosts. Point it only at an
> isolated lab you are authorized to test — a dedicated VPC / internal VMs /
> your own IP. Never at external systems.

---

## How it connects

MCP is a client↔server protocol; RedAmon is always the **MCP client**. The C2 is
wrapped as an **MCP server** by the [`Mythic-MCP`](https://github.com/nbaertsch/Mythic-MCP)
bridge, which speaks Mythic's Hasura GraphQL + REST API. RedAmon dials the bridge
over Streamable HTTP and treats its tools like any other MCP tools — but gated to
the `post_exploitation` phase.

```
┌──────────────────────── redamon-network (docker) ────────────────────────┐
│                                                                           │
│   RedAmon agent  ──MCP (Streamable HTTP)──►  mythic-mcp bridge            │
│   (LangGraph)        http://mythic-mcp:3333/mcp     │                      │
│   MCP *client*                                      │ GraphQL + REST       │
│                                                     ▼                      │
└─────────────────────────────────────────────┐   (your lab network)       │
                                               ▼                            │
                                      Mythic C2 server  ──►  agent callbacks │
                                      (Hasura / RabbitMQ)     on lab hosts   │
```

- **Direction:** RedAmon → bridge → Mythic. RedAmon never exposes a port to the
  C2; it opens the connection.
- **Who is server/who is client:** the bridge is the MCP server, RedAmon the MCP
  client. The bridge is in turn a *client* of Mythic's own API.

---

## Where it wires into RedAmon (no new trust)

The C2 enters through the **same `MCPServer` schema** as a user-added MCP server
([`agentic/mcp_registry.py`](../../agentic/mcp_registry.py)), so nothing in the
agent's trust model changes:

| Concern | How the integration handles it |
| --- | --- |
| **Reachability** | Dialed as an **external** server (never `mark_system`), so it goes through `user_server_http_client`, which refuses any address in the Kali sandbox pool. A C2 lives on the lab network, not a sandbox. |
| **Phase gate** | Server `default_phases = ["post_exploitation"]`, and every tool repeats it. The phase-transition approval gate (`await_approval`) stands between recon and any C2 action. |
| **Dangerous-action gate** | Tasking / payload-build tool descriptions mark them dangerous; the per-tool confirmation gate still applies. |
| **Credentials** | The Mythic API token lives only on the **bridge** (`MYTHIC_API_TOKEN`), never on the agent. The agent holds at most an optional bearer to the bridge. |
| **Off switch** | `REDAMON_C2_ENABLED` unset/false → `build_c2_servers()` returns `[]` → byte-identical to stock. |

Code path:

- [`agentic/c2_integration.py`](../../agentic/c2_integration.py) —
  `build_c2_servers()` builds the `mythic_c2` server + a curated manifest of C2
  tools from env.
- [`agentic/orchestrator.py`](../../agentic/orchestrator.py) —
  `_load_user_mcp_servers()` appends it to the per-run user-server list right
  after parsing, so it rides the normal manifest-load path (phase view, declared
  filter, `MultiServerMCPClient` bind).

The agent's C2 vocabulary (declared in `c2_integration.py`) is a focused post-ex
subset of Mythic-MCP's surface: `mythic_get_active_callbacks`,
`mythic_get_callback`, `mythic_get_loaded_commands`, `mythic_issue_task`,
`mythic_wait_for_task`, `mythic_get_task_output`, `mythic_get_callback_tasks`,
`mythic_search_responses`, `mythic_get_processes_by_callback`,
`mythic_get_screenshots`, `mythic_get_downloaded_files`, `mythic_get_payloads`,
`mythic_create_payload`, `mythic_get_current_operation`. A declared name the live
bridge does not expose simply never registers; extend the list to widen scope.

---

## Deploy

1. **Have a Mythic server** reachable from the docker host, on your lab network,
   with an API token (Mythic UI → Operations → settings → API tokens).

2. **Configure env.** Copy what you need from
   [`integrations/c2_mythic/env.c2.example`](../../integrations/c2_mythic/env.c2.example)
   into the stack's root `.env`:

   ```bash
   REDAMON_C2_ENABLED=1
   MYTHIC_URL=https://mythic.lab.internal:7443
   MYTHIC_API_TOKEN=<your lab Mythic token>
   # MYTHIC_SKIP_TLS_VERIFY=true   # only for a self-signed lab cert
   ```

3. **Bring up the stack with the overlay:**

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.c2.yml up -d --build
   ```

   This builds the `mythic-mcp` bridge (pinned nbaertsch/Mythic-MCP commit),
   waits for its `/healthz`, and starts the agent with the C2 integration on.

4. **Verify.** In a project, drive the agent to the post-exploitation phase and
   approve the transition; the `mythic_*` tools become callable. Before that
   phase they are hidden, by design.

To turn it off, drop the overlay (`docker compose -f docker-compose.yml up -d`)
or set `REDAMON_C2_ENABLED=0`.

---

## Configuration reference

| Variable | Default | Meaning |
| --- | --- | --- |
| `REDAMON_C2_ENABLED` | *(off)* | `1`/`true` turns the agent-side integration on. |
| `REDAMON_C2_PROVIDER` | `mythic` | C2 provider (only `mythic` today). |
| `MYTHIC_MCP_URL` | `http://mythic-mcp:3333/mcp` | Where the agent reaches the bridge. |
| `REDAMON_C2_TRANSPORT` | `streamable_http` | `streamable_http` or `sse`. |
| `REDAMON_C2_PHASES` | `post_exploitation` | Phases the C2 tools are allowed in. |
| `MYTHIC_MCP_TOKEN` | *(none)* | Optional bearer to the bridge (only if proxied). |
| `MYTHIC_URL` | — | Bridge → Mythic server URL. |
| `MYTHIC_API_TOKEN` | — | Bridge → Mythic API token (or `MYTHIC_USERNAME`/`MYTHIC_PASSWORD`). |
| `MYTHIC_SSL` | `true` | Bridge → Mythic over TLS. |
| `MYTHIC_SKIP_TLS_VERIFY` | `false` | Accept a self-signed lab cert. |

---

## Limits / not included

- **No multi-stage planner, pivot/routing map, or internal-asset model.** This is
  the C2 *connection*, not the M1–M4 enhancement — the agent can drive a C2, but
  campaign orchestration across hosts is still manual/LLM-driven.
- **The bridge image builds from source** (Go module proxy + github.com). Pin a
  different revision with `--build-arg MYTHIC_MCP_REF=<ref>`.
- **End-to-end needs a running Mythic.** The integration, overlay, and unit tests
  are verifiable without one; live tasking is not.

Tests: [`agentic/tests/test_c2_integration.py`](../../agentic/tests/test_c2_integration.py).
