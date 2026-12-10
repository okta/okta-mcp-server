# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for user_resources tools — list_user_groups."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from okta_mcp_server.tools.user_resources.user_resources import list_user_groups


USER_ID = "00uTEST000000001"


def _make_ctx():
    """Build a minimal fake Context (no elicitation needed for read-only tools)."""
    from tests.conftest import FakeLifespanContext, FakeOktaAuthManager

    request_context = MagicMock()
    request_context.lifespan_context = FakeLifespanContext(
        okta_auth_manager=FakeOktaAuthManager()
    )
    ctx = MagicMock()
    ctx.request_context = request_context
    return ctx


def _make_group_mock(group_id: str, name: str):
    """Build a fake Okta Group whose to_dict() is what @json_response will surface."""
    group = MagicMock()
    group.id = group_id
    group.profile = MagicMock()
    group.profile.name = name
    group.to_dict.return_value = {"id": group_id, "profile": {"name": name}}
    return group


class TestListUserGroups:
    """Tests for list_user_groups tool."""

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_groups_for_user(self, mock_get_client):
        """A valid user_id should return the list of groups the user belongs to, JSON-serialized."""
        client = AsyncMock()
        groups = [
            _make_group_mock("00gTEST0000001", "Engineering"),
            _make_group_mock("00gTEST0000002", "Everyone"),
        ]
        client.list_user_groups.return_value = (groups, MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

        client.list_user_groups.assert_called_once_with(USER_ID)
        assert len(result) == 2
        assert result[0] == {"id": "00gTEST0000001", "profile": {"name": "Engineering"}}
        assert result[1] == {"id": "00gTEST0000002", "profile": {"name": "Everyone"}}

    @pytest.mark.asyncio
    async def test_result_is_json_serializable(self):
        """The tool's @json_response decorator must hand back plain JSON-native data,
        never raw Okta SDK model objects (see AGENTS.md and issue #14 / #90)."""
        import json

        with patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client") as mock_get_client:
            client = AsyncMock()
            client.list_user_groups.return_value = (
                [_make_group_mock("00gTEST0000001", "Engineering")],
                MagicMock(),
                None,
            )
            mock_get_client.return_value = client

            result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

            json.dumps(result)  # must not raise

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_empty_list_when_user_has_no_groups(self, mock_get_client):
        """A user with no group memberships should return an empty list."""
        client = AsyncMock()
        client.list_user_groups.return_value = ([], MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

        assert result == []

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_empty_list_when_api_returns_none(self, mock_get_client):
        """A None groups response (no memberships) should return an empty list."""
        client = AsyncMock()
        client.list_user_groups.return_value = (None, MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

        assert result == []

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_okta_api_error_is_surfaced(self, mock_get_client):
        """An Okta API error should be returned as a structured error entry in the list."""
        client = AsyncMock()
        client.list_user_groups.return_value = (None, None, "Error: user not found")
        mock_get_client.return_value = client

        result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

        assert len(result) == 1
        assert "error" in result[0]

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_exception_is_surfaced(self, mock_get_client):
        """An unexpected exception should be returned as a structured exception entry."""
        mock_get_client.side_effect = Exception("Connection refused")

        result = await list_user_groups(user_id=USER_ID, ctx=_make_ctx())

        assert len(result) == 1
        assert "exception" in result[0]

    @pytest.mark.asyncio
    async def test_invalid_user_id_rejected_before_api_call(self):
        """A user_id with path traversal characters should be rejected without hitting the API."""
        result = await list_user_groups(user_id="../admin", ctx=_make_ctx())

        assert len(result) == 1
        assert "error" in result[0]

    @pytest.mark.asyncio
    async def test_login_shortname_accepted(self):
        """A login shortname (valid Okta ID format) should pass validation."""
        with patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client") as mock_get_client:
            client = AsyncMock()
            client.list_user_groups.return_value = ([], MagicMock(), None)
            mock_get_client.return_value = client

            result = await list_user_groups(user_id="jdoe", ctx=_make_ctx())

            client.list_user_groups.assert_called_once_with("jdoe")
            assert result == []

    @pytest.mark.asyncio
    async def test_email_login_accepted(self):
        """An email address used as login should pass validation."""
        with patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client") as mock_get_client:
            client = AsyncMock()
            client.list_user_groups.return_value = ([], MagicMock(), None)
            mock_get_client.return_value = client

            result = await list_user_groups(user_id="jdoe@example.com", ctx=_make_ctx())

            client.list_user_groups.assert_called_once_with("jdoe@example.com")
            assert result == []


def _make_device_mock(device_id: str, display_name: str, platform: str):
    """Build a fake UserDevice whose to_dict() is what @json_response will surface."""
    device_dict = {
        "id": device_id,
        "resourceDisplayName": {"value": display_name, "sensitive": False},
        "status": "ACTIVE",
        "profile": {"platform": platform},
    }
    user_device = MagicMock()
    user_device.to_dict.return_value = {
        "created": "2026-12-01T14:07:29.000Z",
        "deviceUserId": f"lnk-{device_id}",
        "device": device_dict,
    }
    return user_device


class TestListUserDevices:
    """Tests for list_user_devices tool."""

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_devices_for_user(self, mock_get_client):
        """A valid user_id should return the devices enrolled by the user, JSON-serialized."""
        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        client = AsyncMock()
        devices = [
            _make_device_mock("guo0000000001", "NOAMNISSAN-PF44", "WINDOWS"),
            _make_device_mock("guo0000000002", "Pixel 9", "ANDROID"),
        ]
        client.list_user_devices.return_value = (devices, MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

        client.list_user_devices.assert_called_once_with(USER_ID)
        assert len(result) == 2
        assert result[0]["device"]["id"] == "guo0000000001"
        assert result[0]["device"]["profile"]["platform"] == "WINDOWS"
        assert result[1]["device"]["resourceDisplayName"]["value"] == "Pixel 9"

    @pytest.mark.asyncio
    async def test_result_is_json_serializable(self):
        """The tool's @json_response decorator must hand back plain JSON-native data,
        never raw Okta SDK model objects (see AGENTS.md and issue #14 / #90)."""
        import json

        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        with patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client") as mock_get_client:
            client = AsyncMock()
            client.list_user_devices.return_value = (
                [_make_device_mock("guo0000000001", "NOAMNISSAN-PF44", "WINDOWS")],
                MagicMock(),
                None,
            )
            mock_get_client.return_value = client

            result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

            json.dumps(result)  # must not raise

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_empty_list_when_user_has_no_devices(self, mock_get_client):
        """A user with no enrolled devices should return an empty list."""
        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        client = AsyncMock()
        client.list_user_devices.return_value = ([], MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

        assert result == []

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_returns_empty_list_when_api_returns_none(self, mock_get_client):
        """A None devices response should return an empty list."""
        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        client = AsyncMock()
        client.list_user_devices.return_value = (None, MagicMock(), None)
        mock_get_client.return_value = client

        result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

        assert result == []

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_okta_api_error_is_surfaced(self, mock_get_client):
        """An Okta API error should be returned as a structured error entry in the list."""
        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        client = AsyncMock()
        client.list_user_devices.return_value = (None, None, "Error: user not found")
        mock_get_client.return_value = client

        result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

        assert len(result) == 1
        assert "error" in result[0]
        assert "user not found" in result[0]["error"]

    @pytest.mark.asyncio
    @patch("okta_mcp_server.tools.user_resources.user_resources.get_okta_client")
    async def test_exception_is_returned_as_error_entry(self, mock_get_client):
        """An unexpected exception should be returned as an exception entry, not raised."""
        from okta_mcp_server.tools.user_resources.user_resources import list_user_devices

        client = AsyncMock()
        client.list_user_devices.side_effect = RuntimeError("connection reset")
        mock_get_client.return_value = client

        result = await list_user_devices(user_id=USER_ID, ctx=_make_ctx())

        assert result == [{"exception": "connection reset"}]
