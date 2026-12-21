"""The external C2 (Mythic) MCP integration: off by default, and when on it is
an external, post-exploitation-only server that never takes the system HTTP
client.

Why these checks matter:
- A C2 marked system, or dialed through `system_server_http_client`, could reach
  a Kali sandbox address (the system client skips the sandbox-pool guard). The
  C2 is external lab infra, so it must stay a user-client server.
- A C2 whose tools are not gated to post_exploitation would let the agent task a
  live implant during recon, before the phase-transition approval gate. Every
  declared tool must carry post_exploitation only.
- A raise inside build_c2_servers() would run in the MCP manifest load and drop
  every user server, so a misconfiguration must degrade to "no C2", never a raise.
"""
from __future__ import annotations

import os
import unittest
from unittest import mock

import c2_integration
import mcp_registry


def _env(**kw):
    """Patch os.environ with exactly the C2 keys given (others cleared)."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(("REDAMON_C2", "MYTHIC_MCP"))}
    base.update(kw)
    return mock.patch.dict(os.environ, base, clear=True)


class BuildC2ServersTest(unittest.TestCase):
    def test_disabled_by_default(self):
        with _env():
            self.assertEqual(c2_integration.build_c2_servers(), [])
            self.assertFalse(c2_integration.c2_enabled())

    def test_explicit_false_is_off(self):
        for val in ("0", "false", "no", "off", ""):
            with _env(REDAMON_C2_ENABLED=val):
                self.assertEqual(c2_integration.build_c2_servers(), [], val)

    def test_enabled_builds_one_external_postex_server(self):
        with _env(REDAMON_C2_ENABLED="1"):
            servers = c2_integration.build_c2_servers()
        self.assertEqual(len(servers), 1)
        srv = servers[0]
        self.assertEqual(srv.id, c2_integration.C2_SERVER_ID)
        self.assertEqual(srv.transport, "streamable_http")
        self.assertEqual(srv.url, "http://mythic-mcp:3333/mcp")
        self.assertEqual(srv.default_phases, ["post_exploitation"])
        # Never system: must be dialed through the sandbox-pool-guarded user client.
        self.assertFalse(srv._system)
        self.assertTrue(srv.tools)
        for t in srv.tools:
            self.assertEqual(t.default_phases, ["post_exploitation"], t.name)

    def test_not_reserved_as_a_system_id(self):
        # The C2 rides the user path, so its id must NOT be in SYSTEM_SERVER_IDS
        # (that set would make validate_servers drop a user-supplied twin, and it
        # marks ids the system client owns).
        self.assertNotIn(c2_integration.C2_SERVER_ID, mcp_registry.SYSTEM_SERVER_IDS)

    def test_tool_names_do_not_collide_with_builtins(self):
        with _env(REDAMON_C2_ENABLED="1"):
            srv = c2_integration.build_c2_servers()[0]
        builtins = mcp_registry._builtin_tool_names()
        for t in srv.tools:
            self.assertNotIn(t.name, builtins, t.name)

    def test_to_mcp_servers_dict_uses_user_client(self):
        with _env(REDAMON_C2_ENABLED="1"):
            srv = c2_integration.build_c2_servers()[0]
        config, _warnings = mcp_registry.to_mcp_servers_dict([srv])
        entry = config[c2_integration.C2_SERVER_ID]
        self.assertEqual(entry["transport"], "streamable_http")
        self.assertIs(entry["httpx_client_factory"], mcp_registry.user_server_http_client)
        self.assertIsNot(entry["httpx_client_factory"], mcp_registry.system_server_http_client)

    def test_bearer_only_when_token_set(self):
        with _env(REDAMON_C2_ENABLED="1"):
            self.assertIsNone(c2_integration.build_c2_servers()[0].auth)
        with _env(REDAMON_C2_ENABLED="1", MYTHIC_MCP_TOKEN="secret"):
            srv = c2_integration.build_c2_servers()[0]
            self.assertIsNotNone(srv.auth)
            self.assertEqual(srv.auth.token, "secret")

    def test_url_and_transport_overridable(self):
        with _env(REDAMON_C2_ENABLED="1",
                  MYTHIC_MCP_URL="http://c2.lab.internal:9000/mcp",
                  REDAMON_C2_TRANSPORT="sse"):
            srv = c2_integration.build_c2_servers()[0]
        self.assertEqual(srv.url, "http://c2.lab.internal:9000/mcp")
        self.assertEqual(srv.transport, "sse")

    def test_invalid_transport_falls_back(self):
        with _env(REDAMON_C2_ENABLED="1", REDAMON_C2_TRANSPORT="stdio"):
            srv = c2_integration.build_c2_servers()[0]
        self.assertEqual(srv.transport, "streamable_http")

    def test_custom_phases_parsed_and_filtered(self):
        with _env(REDAMON_C2_ENABLED="1", REDAMON_C2_PHASES="exploitation, post_exploitation, bogus"):
            srv = c2_integration.build_c2_servers()[0]
        self.assertEqual(srv.default_phases, ["exploitation", "post_exploitation"])

    def test_empty_phases_defaults_to_postex(self):
        with _env(REDAMON_C2_ENABLED="1", REDAMON_C2_PHASES="bogus,,"):
            srv = c2_integration.build_c2_servers()[0]
        self.assertEqual(srv.default_phases, ["post_exploitation"])

    def test_unknown_provider_disables(self):
        with _env(REDAMON_C2_ENABLED="1", REDAMON_C2_PROVIDER="cobaltstrike"):
            self.assertEqual(c2_integration.build_c2_servers(), [])

    def test_never_raises_on_bad_config(self):
        # A build problem must degrade to [] (it runs inside the MCP manifest load).
        with _env(REDAMON_C2_ENABLED="1"):
            with mock.patch.object(c2_integration, "_MYTHIC_TOOLS", [("x",)]):  # malformed row
                self.assertEqual(c2_integration.build_c2_servers(), [])


if __name__ == "__main__":
    unittest.main()
