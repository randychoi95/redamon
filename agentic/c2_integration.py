"""C2 integration: register an external Command-and-Control server as a
post-exploitation-only MCP server the agent can drive.

RedAmon ships real exploitation + Meterpreter sessions, but no dedicated C2.
This module bolts a C2 onto the agent the same way a user-added MCP server
works -- through the one `MCPServer` schema in `mcp_registry` -- so nothing in
the agent's trust model changes:

- The C2 is dialed as an **external** server (never marked system), so it goes
  through `user_server_http_client`, which refuses any address in the Kali
  sandbox pool. A C2 lives on the operator's lab network, not a sandbox.
- Its tools are gated to `post_exploitation` via `default_phases`, so the
  phase-transition approval gate (await_approval) and the dangerous-tool
  confirmation gate still stand between the agent and any C2 action.
- It is OFF unless `REDAMON_C2_ENABLED` is truthy, so the default stack and
  every existing test are byte-identical with it disabled.

The server is injected into the per-run user-server list in
`orchestrator._load_user_mcp_servers`, so it rides the normal manifest-load
path (phase view, declared-tool filter, MultiServerMCPClient bind).

Only Mythic (via nbaertsch/Mythic-MCP, Streamable HTTP on :3333/mcp) is wired
today; `REDAMON_C2_PROVIDER` leaves room for others. The tool manifest below is
a curated post-ex subset of Mythic-MCP's surface -- a declared name that the
live server does not expose simply never registers, and a live tool not
declared here is filtered out, so this list is the agent's C2 vocabulary.
"""

from __future__ import annotations

import logging
import os
from typing import List

logger = logging.getLogger(__name__)

#: The id the C2 server takes in the registry. Reserved while C2 is enabled: a
#: user server with the same id would be overwritten in the client config.
C2_SERVER_ID = "mythic_c2"

_DEFAULT_URL = "http://mythic-mcp:3333/mcp"
_DEFAULT_TRANSPORT = "streamable_http"
_DEFAULT_PHASES = ("post_exploitation",)
_VALID_PHASES = {"informational", "exploitation", "post_exploitation"}


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def c2_enabled() -> bool:
    """Whether the C2 integration is switched on for this deployment."""
    return _truthy(os.getenv("REDAMON_C2_ENABLED"))


def _phases() -> List[str]:
    raw = os.getenv("REDAMON_C2_PHASES", "")
    picked = [p.strip() for p in raw.split(",") if p.strip() and p.strip() in _VALID_PHASES]
    return picked or list(_DEFAULT_PHASES)


# Curated post-exploitation C2 vocabulary. Names match nbaertsch/Mythic-MCP
# tool registrations verbatim (pkg/server/tools_*.go); grouped triage -> tasking
# -> loot -> payloads so the agent reads it as a workflow.
_MYTHIC_TOOLS = [
    # --- triage: what sessions / operation do we have? ---
    ("mythic_get_current_operation",
     "Read the active Mythic operation (scope, operators, id).",
     "First C2 call of a post-ex phase, to confirm which operation the callbacks belong to.",
     "no arguments",
     "Returns the operator's current Mythic operation so later callback/task calls are scoped to it."),
    ("mythic_get_active_callbacks",
     "List live agent callbacks (active C2 sessions).",
     "To enumerate footholds before tasking: host, user, integrity, last check-in, payload type.",
     "no arguments (optionally a limit)",
     "Lists every active callback in the current operation -- the agent's view of live sessions to act on."),
    ("mythic_get_callback",
     "Fetch one callback's full detail by id.",
     "After picking a session from get_active_callbacks, to read its host/user/arch before tasking.",
     '{"callback_id": <int>}',
     "Returns one callback's metadata (host, user, PID, integrity level, IPs) for the chosen session."),
    ("mythic_get_loaded_commands",
     "List the commands a given callback can run.",
     "Before issue_task, to confirm the agent payload actually supports the command you intend.",
     '{"callback_id": <int>}',
     "Returns the loaded command set for a callback so tasking stays within what the payload supports."),
    # --- tasking: act on a session ---
    ("mythic_issue_task",
     "Issue a command to a callback (the core C2 action).",
     "To run a post-ex command (shell, ls, ps, download, lateral-movement module) on a chosen session.",
     '{"callback_id": <int>, "command": "<name>", "parameters": "<string or json>"}',
     "Queues a command on a callback and returns the task id. This is a DANGEROUS, operator-approved C2 action: it executes on a compromised host, so it runs only after the post-exploitation gate."),
    ("mythic_wait_for_task",
     "Block until a tasked command completes.",
     "Right after issue_task, to synchronously wait for the result instead of polling.",
     '{"task_id": <int>, "timeout": <seconds, optional>}',
     "Waits for a task to reach a completed/error state and returns its final status for the agent to read next."),
    ("mythic_get_task_output",
     "Read the output of a completed task.",
     "After wait_for_task (or later), to collect command results for analysis and the graph.",
     '{"task_id": <int>}',
     "Returns the accumulated responses/output of a task so the agent can reason over what the C2 command produced."),
    ("mythic_get_callback_tasks",
     "List the task history of a callback.",
     "To review what has already been run on a session, or to recover task ids for output retrieval.",
     '{"callback_id": <int>}',
     "Returns the ordered task history for a callback, giving the agent memory of prior actions on that session."),
    ("mythic_search_responses",
     "Search across task responses for a string.",
     "To find a credential, path, or token across everything the C2 has already collected.",
     '{"search": "<substring>"}',
     "Full-text search over collected task responses in the operation -- a fast way to locate loot already gathered."),
    # --- loot: pull what sessions gathered ---
    ("mythic_get_processes_by_callback",
     "List processes seen from a callback.",
     "During host triage / lateral-movement planning, to read the remote process list.",
     '{"callback_id": <int>}',
     "Returns the process listing associated with a callback so the agent can pick injection or escalation targets."),
    ("mythic_get_screenshots",
     "List screenshots captured by agents.",
     "To review visual evidence an agent captured on a compromised desktop.",
     "no arguments (optionally a callback filter)",
     "Lists screenshots collected in the operation, letting the agent reference captured desktop evidence."),
    ("mythic_get_downloaded_files",
     "List files downloaded from agents.",
     "To see loot already exfiltrated before deciding what else to pull.",
     "no arguments (optionally a callback filter)",
     "Lists files downloaded from callbacks so the agent knows what has already been collected from targets."),
    # --- payloads: build / enumerate implants ---
    ("mythic_get_payloads",
     "List built payloads in the operation.",
     "To find an existing implant to reuse for a new foothold or lateral move.",
     "no arguments",
     "Lists the operation's built payloads (type, filename, build status) so the agent can reuse an implant."),
    ("mythic_create_payload",
     "Build a new agent payload.",
     "When a new implant is needed for lateral movement or a fresh callback, within lab scope only.",
     '{"payload_type": "<name>", "c2_profile": "<name>", "parameters": {..}}',
     "Requests a new payload build from Mythic. A DANGEROUS, operator-approved action -- it creates an implant and is gated behind post-exploitation approval."),
]


def build_c2_servers() -> List["object"]:
    """The external C2 MCP server(s) to append to a run's user-server list.

    Returns ``[]`` when the integration is off, misconfigured, or the provider
    is unknown. Never raises: it runs inside the MCP manifest load, and a raise
    there would drop every user server, so any problem degrades to "no C2".
    """
    if not c2_enabled():
        return []
    try:
        from mcp_registry import MCPServer, BearerAuth, ToolSpec

        provider = os.getenv("REDAMON_C2_PROVIDER", "mythic").strip().lower() or "mythic"
        if provider != "mythic":
            logger.warning("[c2] REDAMON_C2_PROVIDER=%r is not supported; C2 disabled", provider)
            return []

        url = os.getenv("MYTHIC_MCP_URL", _DEFAULT_URL).strip() or _DEFAULT_URL
        transport = os.getenv("REDAMON_C2_TRANSPORT", _DEFAULT_TRANSPORT).strip() or _DEFAULT_TRANSPORT
        if transport not in ("sse", "streamable_http"):
            logger.warning("[c2] REDAMON_C2_TRANSPORT=%r invalid; using %s", transport, _DEFAULT_TRANSPORT)
            transport = _DEFAULT_TRANSPORT

        phases = _phases()

        # The :3333/mcp endpoint is unauthenticated by default; a token is only
        # needed when a reverse proxy fronts it. Build auth lazily so no bogus
        # bearer is sent when none is configured.
        token = os.getenv("MYTHIC_MCP_TOKEN", "").strip()
        auth = BearerAuth(token=token) if token else None

        tools = [
            ToolSpec(name=n, purpose=p, when_to_use=w, args_format=a, description=d,
                     default_phases=list(phases))
            for (n, p, w, a, d) in _MYTHIC_TOOLS
        ]

        server = MCPServer(
            id=C2_SERVER_ID,
            name="Mythic C2 (external)",
            description=(
                "External Mythic C2, driven via nbaertsch/Mythic-MCP. Post-exploitation "
                "only: enumerate live callbacks, task compromised sessions, collect loot, "
                "and build payloads -- all behind RedAmon's phase and approval gates."
            ),
            enabled=True,
            transport=transport,
            url=url,
            default_phases=list(phases),
            tags=["c2", "post-exploitation", "mythic"],
            auth=auth,
            connect_timeout=int(os.getenv("REDAMON_C2_CONNECT_TIMEOUT", "60") or "60"),
            read_timeout=int(os.getenv("REDAMON_C2_READ_TIMEOUT", "600") or "600"),
            tools=tools,
        )
        # NOT mark_system: the C2 is external lab infra and must be dialed through
        # user_server_http_client (which refuses the sandbox pool), never the
        # system client that is allowed to reach a Kali sandbox address.
        logger.info("[c2] Mythic C2 registered: url=%s transport=%s phases=%s tools=%d",
                    url, transport, ",".join(phases), len(tools))
        return [server]
    except Exception:  # never break MCP load over a C2 config problem
        logger.exception("[c2] failed to build C2 server; continuing without C2")
        return []
