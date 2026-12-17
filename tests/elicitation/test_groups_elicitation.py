# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for group deletion with elicitation support."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from okta_mcp_server.tools.groups.groups import delete_group


GROUP_ID = "00g1234567890ABCDEF"


# ---------------------------------------------------------------------------
# delete_group — elicitation flows
# ---------------------------------------------------------------------------

class TestDeleteGroupElicitation:
    """Tests for delete_group when the client supports elicitation."""

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.groups.groups.get_okta_client")
    async def test_accept_confirmed_deletes_group(self, mock_get_client, ctx_elicit_accept_true, mock_okta_client):
        mock_get_client.return_value = mock_okta_client

        result = await delete_group(GROUP_ID, ctx=ctx_elicit_accept_true)

        mock_okta_client.delete_group.assert_awaited_once_with(GROUP_ID)
        assert result[0]["message"] == f"Group {GROUP_ID} deleted successfully"

    @pytest.mark.asyncio
    async def test_accept_not_confirmed_cancels(self, ctx_elicit_accept_false):
        result = await delete_group(GROUP_ID, ctx=ctx_elicit_accept_false)

        assert "cancelled" in result[0]["message"].lower()

    @pytest.mark.asyncio
    async def test_decline_cancels(self, ctx_elicit_decline):
        result = await delete_group(GROUP_ID, ctx=ctx_elicit_decline)

        assert "cancelled" in result[0]["message"].lower()

    @pytest.mark.asyncio
    async def test_cancel_cancels(self, ctx_elicit_cancel):
        result = await delete_group(GROUP_ID, ctx=ctx_elicit_cancel)

        assert "cancelled" in result[0]["message"].lower()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.groups.groups.get_okta_client")
    async def test_okta_api_error(self, mock_get_client, ctx_elicit_accept_true):
        client = AsyncMock()
        client.delete_group.return_value = (None, "API Error: group not found")
        mock_get_client.return_value = client

        result = await delete_group(GROUP_ID, ctx=ctx_elicit_accept_true)

        assert "error" in result[0]

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.groups.groups.get_okta_client")
    async def test_exception_during_delete(self, mock_get_client, ctx_elicit_accept_true):
        mock_get_client.side_effect = Exception("Connection refused")

        result = await delete_group(GROUP_ID, ctx=ctx_elicit_accept_true)

        assert "error" in result[0]


# ---------------------------------------------------------------------------
# delete_group — fallback flows
# ---------------------------------------------------------------------------

class TestDeleteGroupFallback:
    """delete_group when the client does NOT support elicitation.

    This previously returned a payload directing the model to call
    ``confirm_delete_group`` with ``confirmation="DELETE"``. That string was
    ordinary model-generated tool input, so the model could satisfy it without a
    human — and could call the confirm tool directly, with no prior
    ``delete_group`` call at all. Both the deferral and the confirm tool have
    been removed; the operation must now be refused outright.
    """

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.groups.groups.get_okta_client")
    async def test_fallback_refuses_and_does_not_call_okta(
        self, mock_get_client, ctx_no_elicitation, mock_okta_client
    ):
        mock_get_client.return_value = mock_okta_client

        result = await delete_group(GROUP_ID, ctx=ctx_no_elicitation)

        mock_okta_client.delete_group.assert_not_awaited()
        assert result[0]["performed"] is False
        assert result[0]["confirmation_unavailable"] is True
        assert result[0]["tool"] == "delete_group"

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.groups.groups.get_okta_client")
    async def test_exception_fallback_refuses_and_does_not_call_okta(
        self, mock_get_client, ctx_elicit_exception, mock_okta_client
    ):
        mock_get_client.return_value = mock_okta_client

        result = await delete_group(GROUP_ID, ctx=ctx_elicit_exception)

        mock_okta_client.delete_group.assert_not_awaited()
        assert result[0]["performed"] is False

    @pytest.mark.asyncio
    async def test_refusal_does_not_name_a_confirm_tool(self, ctx_no_elicitation):
        """The old payload told the model which tool to call next. Nothing in
        the refusal may point at a model-callable approval path."""
        result = await delete_group(GROUP_ID, ctx=ctx_no_elicitation)

        assert "tool_to_use" not in result[0]
        assert "confirm_delete_group" not in str(result[0])


# ---------------------------------------------------------------------------
# Legacy confirm tools must no longer exist
# ---------------------------------------------------------------------------

class TestLegacyConfirmToolRemoved:
    """``confirm_delete_group`` was a model-satisfiable destructive sink."""

    def test_confirm_delete_group_is_gone(self):
        from okta_mcp_server.tools.groups import groups

        assert not hasattr(groups, "confirm_delete_group")

    def test_confirm_delete_group_is_not_in_the_scope_registry(self):
        from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

        assert "confirm_delete_group" not in TOOL_SCOPE_REGISTRY
