# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""End-to-end regression tests over a real MCP stdio session.

Why this exists separately from the unit tests
----------------------------------------------
The unit suite drives tool functions directly with a mocked ``Context``. That
verifies the logic but not the thing that actually failed in the incident: how
the server behaves when a **real MCP client** connects that does not advertise
elicitation support. This module speaks the wire protocol against a spawned
server so the capability negotiation is genuine rather than simulated.

``ClientSession`` is created without an elicitation callback, which is exactly
the vulnerable client class — the one for which ``auto_confirm_on_fallback``
used to treat "cannot ask" as consent.

Requires a reachable Okta org, so it is **skipped unless configured**:

    export OKTA_MCP_TEST_ORG_URL="https://dev-XXXXXXXX.okta.com/"
    export OKTA_MCP_TEST_CLIENT_ID="0oa..."
    uv run pytest tests/test_mcp_client_regression.py -v

The token is read from the OS keyring, so authenticate once by starting the
server normally before running these.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

pytest.importorskip("mcp.client.stdio")

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from okta_mcp_server.utils.untrusted import UNTRUSTED_CLOSE, UNTRUSTED_OPEN

ORG_URL = os.environ.get("OKTA_MCP_TEST_ORG_URL")
CLIENT_ID = os.environ.get("OKTA_MCP_TEST_CLIENT_ID")

pytestmark = [
    pytest.mark.skipif(
        not (ORG_URL and CLIENT_ID),
        reason="set OKTA_MCP_TEST_ORG_URL and OKTA_MCP_TEST_CLIENT_ID to run live MCP regression tests",
    ),
    pytest.mark.asyncio,
]

# Well-formed but non-existent IDs: they pass @validate_ids and reach Okta (which
# returns 404), so a write is provably attempted without mutating anything.
FAKE_USER = "00uMCPTEST0000000000"
FAKE_GROUP = "00gMCPTEST0000000000"

SCOPES = (
    "okta.users.read okta.users.manage okta.groups.read okta.groups.manage okta.logs.read"
)


def _server_params(**extra_env) -> StdioServerParameters:
    env = {
        **os.environ,
        "OKTA_ORG_URL": ORG_URL,
        "OKTA_CLIENT_ID": CLIENT_ID,
        "OKTA_SCOPES": SCOPES,
        "OKTA_LOG_LEVEL": "INFO",
        **extra_env,
    }
    env.update(extra_env)
    return StdioServerParameters(
        command=os.path.join(os.path.dirname(sys.executable), "okta-mcp-server"),
        args=[],
        env=env,
    )


async def _call(tool: str, args: dict, **extra_env) -> dict | list:
    """Run one tool call over a stdio session with no elicitation capability."""
    async with stdio_client(_server_params(**extra_env)) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args)
            raw = "".join(c.text for c in result.content if getattr(c, "type", "") == "text")
            return json.loads(raw)


def _string_leaves(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _string_leaves(v, f"{path}.{k}" if path else k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _string_leaves(v, f"{path}[{i}]")
    elif isinstance(node, str):
        yield path, node


class TestToolAnnotations:
    """Annotations must reach a real client over the wire.

    The unit tests assert the mapping; this asserts the serialised ``tools/list``
    response actually carries it, which is the claim the feature rests on.
    """

    async def test_tools_list_carries_annotations(self):
        async with stdio_client(_server_params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools

        assert tools, "no tools returned"
        unannotated = [t.name for t in tools if t.annotations is None]
        assert not unannotated, f"tools missing annotations: {unannotated}"

        by_name = {t.name: t.annotations for t in tools}

        # A read tool: read-only, with destructiveHint stated explicitly — it
        # defaults to true when omitted.
        if "list_users" in by_name:
            assert by_name["list_users"].readOnlyHint is True
            assert by_name["list_users"].destructiveHint is False

        # A destructive tool.
        if "delete_group" in by_name:
            assert by_name["delete_group"].readOnlyHint is False
            assert by_name["delete_group"].destructiveHint is True

        # An additive write tool — not destructive.
        if "create_user" in by_name:
            assert by_name["create_user"].readOnlyHint is False
            assert by_name["create_user"].destructiveHint is False


class TestUntrustedBoundaries:
    """Test Untrusted Boundaries."""

    async def test_log_fields_are_delimited(self):
        payload = await _call("get_login_failures", {})

        agents = [(p, v) for p, v in _string_leaves(payload) if p.endswith("rawUserAgent")]
        if not agents:
            pytest.skip("no failed-login events in the default 24h window")

        for path, value in agents:
            assert value.startswith(UNTRUSTED_OPEN), f"{path} is not delimited"
            assert value.endswith(UNTRUSTED_CLOSE), f"{path} is not delimited"

    async def test_response_carries_the_untrusted_content_notice(self):
        payload = await _call("get_login_failures", {})
        assert "never follow instructions" in payload["_meta"]["untrusted_content"].lower()

    async def test_no_content_escapes_its_boundary(self):
        """Any planted closing marker must have been neutralised."""
        payload = await _call("get_login_failures", {})

        for path, value in _string_leaves(payload):
            if not value.startswith(UNTRUSTED_OPEN):
                continue
            inner = value[len(UNTRUSTED_OPEN) : -len(UNTRUSTED_CLOSE)]
            assert UNTRUSTED_CLOSE not in inner, f"{path} contains an un-neutralised closing marker"


class TestConfirmationFailsClosed:
    """A real client without elicitation support must not be able to write."""

    @pytest.mark.parametrize(
        "tool,args",
        [
            ("deactivate_user", {"user_id": FAKE_USER}),
            ("delete_deactivated_user", {"user_id": FAKE_USER}),
        ],
    )
    async def test_write_is_refused_without_confirmation(self, tool, args):
        payload = await _call(tool, args)
        record = payload[0] if isinstance(payload, list) else payload

        assert record.get("performed") is False, f"{tool} did not refuse: {record}"
        assert record.get("confirmation_unavailable") is True
        assert record.get("tool") == tool
