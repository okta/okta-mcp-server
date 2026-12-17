# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for create_policy / update_policy request bodies and status handling.

Two defects are covered:

1. ``conditions`` and ``settings`` were dropped because the SDK coerced the dict
   to the base ``Policy`` model. The tools now send the body verbatim through the
   request executor; these tests assert the exact body that reaches the wire.
2. ``status`` was ignored because Okta disregards it in the body. Create now
   uses ``?activate=false``; update follows the replace with the lifecycle call,
   and deactivating asks for the same confirmation as deactivate_policy. On a
   client that cannot prompt, deactivation is refused (fail closed).

Any remaining difference in status or group scope is returned as a ``warning``.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import okta.models as okta_models
import pytest

from okta_mcp_server.tools.policies.policies import create_policy, update_policy
from okta_mcp_server.utils.elicitation import elicit_or_fallback

POLICY_ID = "00p1a2b3c4d5e6f7g8h9"
GROUP_ID = "00g1a2b3c4d5e6f7g8h9"
OTHER_GROUP = "00g9z8y7x6w5v4u3t2s1"

PATCH_CLIENT = "okta_mcp_server.tools.policies.policies.get_okta_client"

ALL_POLICY_TYPES = [
    "OKTA_SIGN_ON",
    "PASSWORD",
    "MFA_ENROLL",
    "ACCESS_POLICY",
    "PROFILE_ENROLLMENT",
    "POST_AUTH_SESSION",
    "ENTITY_RISK",
    "DEVICE_SIGNAL_COLLECTION",
]


def _password_policy(status: str | None = None, groups: list | None = None) -> dict:
    data = {
        "type": "PASSWORD",
        "name": "Contractors",
        "conditions": {
            "people": {"groups": {"include": groups or [GROUP_ID]}},
            "authProvider": {"provider": "OKTA"},
        },
        "settings": {"password": {"complexity": {"minLength": 12}}},
    }
    if status is not None:
        data["status"] = status
    return data


def _okta_response(request_body: dict, *, status: str = "ACTIVE", groups: list | None = None) -> dict:
    """What Okta returns: the request echoed with an id and the given status / groups."""
    body = json.loads(json.dumps(request_body))
    body["id"] = POLICY_ID
    body["status"] = status
    if groups is not None:
        body.setdefault("conditions", {}).setdefault("people", {})["groups"] = {"include": groups}
    return body


class _Executor:
    """Records each request and returns queued responses in order."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.create_request = AsyncMock(side_effect=self._create)
        self.execute = AsyncMock(side_effect=self._execute)

    async def _create(self, *, method, url, body, headers, oauth, keep_empty_params):
        req = {"method": method, "url": url, "body": body, "keep_empty_params": keep_empty_params}
        self.requests.append(req)
        return req, None

    async def _execute(self, request):
        resp = self.responses.pop(0)
        if isinstance(resp, Exception):
            return None, None, resp
        return MagicMock(), json.dumps(resp) if resp is not None else "", None


def _client(*responses, lifecycle_err=None):
    executor = _Executor(*responses)
    client = MagicMock()
    client.get_request_executor.return_value = executor
    client.activate_policy = AsyncMock(return_value=(MagicMock(), lifecycle_err))
    client.deactivate_policy = AsyncMock(return_value=(MagicMock(), lifecycle_err))
    # The old SDK paths must no longer be used.
    client.create_policy = AsyncMock(side_effect=AssertionError("client.create_policy must not be called"))
    client.replace_policy = AsyncMock(side_effect=AssertionError("client.replace_policy must not be called"))
    return client, executor


# ---------------------------------------------------------------------------
# Body fidelity
# ---------------------------------------------------------------------------


class TestBodyIsSentVerbatim:
    def test_regression_sdk_base_model_drops_conditions_and_settings(self):
        """Documents the SDK behaviour the tools now avoid."""
        sent = okta_models.Policy(**_password_policy()).to_dict()
        assert "conditions" not in sent
        assert "settings" not in sent

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_create_sends_conditions_and_settings(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy()
        client, executor = _client(_okta_response(data))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        (req,) = executor.requests
        assert req["method"] == "POST"
        assert req["url"] == "/api/v1/policies"
        assert req["body"] == data
        assert req["keep_empty_params"] is True
        assert result["conditions"]["people"]["groups"]["include"] == [GROUP_ID]
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_update_sends_conditions_and_settings(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy()
        client, executor = _client(_okta_response(data))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        (req,) = executor.requests
        assert req["method"] == "PUT"
        assert req["url"] == f"/api/v1/policies/{POLICY_ID}"
        assert req["body"] == data
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    @pytest.mark.parametrize("policy_type", ALL_POLICY_TYPES)
    async def test_every_policy_type_is_sent_unchanged(self, mock_get_client, policy_type, ctx_no_elicitation):
        data = {
            "type": policy_type,
            "name": f"zz {policy_type}",
            "conditions": {"people": {"groups": {"include": [GROUP_ID]}}},
            "settings": {"anything": {"nested": True}},
        }
        client, executor = _client(_okta_response(data))
        mock_get_client.return_value = client

        await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        assert executor.requests[0]["body"] == data

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_type_and_status_are_uppercased_and_input_not_mutated(
        self, mock_get_client, ctx_no_elicitation
    ):
        data = {**_password_policy(), "type": "password", "status": "active"}
        original = json.loads(json.dumps(data))
        client, executor = _client(_okta_response({**data, "type": "PASSWORD"}))
        mock_get_client.return_value = client

        await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        body = executor.requests[0]["body"]
        assert body["type"] == "PASSWORD"
        assert body["status"] == "ACTIVE"
        assert data == original

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_create_without_type_returns_error_and_sends_nothing(self, mock_get_client, ctx_no_elicitation):
        client, executor = _client()
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data={"name": "x"})

        assert "missing the required 'type' field" in result["error"]
        assert executor.requests == []

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_invalid_status_returns_error_and_sends_nothing(self, mock_get_client, ctx_no_elicitation):
        client, executor = _client()
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=_password_policy(status="DISABLED"))

        assert "unsupported 'status' value 'DISABLED'" in result["error"]
        assert executor.requests == []

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_api_error_is_returned(self, mock_get_client, ctx_no_elicitation):
        client, _ = _client(Exception("E0000001 Api validation failed"))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=_password_policy())

        assert result == {"error": "E0000001 Api validation failed"}


# ---------------------------------------------------------------------------
# Status on create
# ---------------------------------------------------------------------------


class TestCreateStatus:
    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_inactive_uses_activate_false(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(status="INACTIVE")
        client, executor = _client(_okta_response(data, status="INACTIVE"))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        assert executor.requests[0]["url"] == "/api/v1/policies?activate=false"
        assert result["status"] == "INACTIVE"
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    @pytest.mark.parametrize("status", [None, "ACTIVE"])
    async def test_active_or_omitted_uses_plain_create(self, mock_get_client, status, ctx_no_elicitation):
        data = _password_policy(status=status)
        client, executor = _client(_okta_response(data))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        assert executor.requests[0]["url"] == "/api/v1/policies"
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_status_mismatch_returns_warning(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(status="INACTIVE")
        client, _ = _client(_okta_response(data, status="ACTIVE"))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        assert "status: requested INACTIVE, got ACTIVE" in result["warning"]
        assert "deactivate_policy" in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_group_scope_mismatch_returns_warning(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy()
        client, _ = _client(_okta_response(data, groups=[OTHER_GROUP]))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        expected = f"conditions.people.groups.include: requested ['{GROUP_ID}'], got ['{OTHER_GROUP}']"
        assert expected in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_group_order_does_not_matter(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(groups=[GROUP_ID, OTHER_GROUP])
        client, _ = _client(_okta_response(data, groups=[OTHER_GROUP, GROUP_ID]))
        mock_get_client.return_value = client

        result = await create_policy(ctx=ctx_no_elicitation, policy_data=data)

        assert "warning" not in result


# ---------------------------------------------------------------------------
# Status on update
# ---------------------------------------------------------------------------


class TestUpdateStatus:
    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_activates_after_replace(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(status="ACTIVE")
        client, executor = _client(_okta_response(data, status="INACTIVE"), _okta_response(data, status="ACTIVE"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        client.activate_policy.assert_awaited_once_with(POLICY_ID)
        assert [r["method"] for r in executor.requests] == ["PUT", "GET"]
        assert result["status"] == "ACTIVE"
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_deactivates_after_confirmation(self, mock_get_client, ctx_elicit_accept_true):
        data = _password_policy(status="INACTIVE")
        client, _ = _client(_okta_response(data, status="ACTIVE"), _okta_response(data, status="INACTIVE"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_elicit_accept_true, policy_id=POLICY_ID, policy_data=data)

        ctx_elicit_accept_true.elicit.assert_awaited_once()
        client.deactivate_policy.assert_awaited_once_with(POLICY_ID)
        assert result["status"] == "INACTIVE"
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    @pytest.mark.parametrize("ctx_name", ["ctx_elicit_accept_false", "ctx_elicit_decline", "ctx_elicit_cancel"])
    async def test_deactivation_not_confirmed_keeps_status_and_warns(self, mock_get_client, ctx_name, request):
        ctx = request.getfixturevalue(ctx_name)
        data = _password_policy(status="INACTIVE")
        client, executor = _client(_okta_response(data, status="ACTIVE"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx, policy_id=POLICY_ID, policy_data=data)

        client.deactivate_policy.assert_not_called()
        assert [r["method"] for r in executor.requests] == ["PUT"]
        assert result["status"] == "ACTIVE"
        assert "deactivation was not confirmed" in result["warning"]
        assert "status: requested INACTIVE, got ACTIVE" in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_deactivation_refused_when_client_cannot_confirm(self, mock_get_client, ctx_no_elicitation):
        """Fail closed: a client that can't prompt must not get an implicit deactivation."""
        data = _password_policy(status="INACTIVE")
        client, executor = _client(_okta_response(data, status="ACTIVE"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        client.deactivate_policy.assert_not_called()
        assert [r["method"] for r in executor.requests] == ["PUT"]
        assert result["status"] == "ACTIVE"
        assert "cannot display a confirmation prompt" in result["warning"]
        assert "status: requested INACTIVE, got ACTIVE" in result["warning"]
        assert "deactivate_policy" in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_deactivation_decision_is_audited_under_update_policy(self, mock_get_client, ctx_elicit_accept_true):
        data = _password_policy(status="INACTIVE")
        client, _ = _client(_okta_response(data, status="ACTIVE"), _okta_response(data, status="INACTIVE"))
        mock_get_client.return_value = client

        with patch("okta_mcp_server.tools.policies.policies.elicit_or_fallback", wraps=elicit_or_fallback) as spy:
            await update_policy(ctx=ctx_elicit_accept_true, policy_id=POLICY_ID, policy_data=data)

        assert spy.await_args.kwargs["tool_name"] == "update_policy"
        assert spy.await_args.kwargs["resource"] == POLICY_ID

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_activation_does_not_prompt(self, mock_get_client, ctx_elicit_accept_true):
        data = _password_policy(status="ACTIVE")
        client, _ = _client(_okta_response(data, status="INACTIVE"), _okta_response(data, status="ACTIVE"))
        mock_get_client.return_value = client

        await update_policy(ctx=ctx_elicit_accept_true, policy_id=POLICY_ID, policy_data=data)

        ctx_elicit_accept_true.elicit.assert_not_called()

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    @pytest.mark.parametrize("status, current", [(None, "ACTIVE"), (None, "INACTIVE"), ("INACTIVE", "INACTIVE")])
    async def test_no_lifecycle_when_omitted_or_matching(
        self, mock_get_client, status, current, ctx_elicit_accept_true
    ):
        data = _password_policy(status=status)
        client, executor = _client(_okta_response(data, status=current))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_elicit_accept_true, policy_id=POLICY_ID, policy_data=data)

        client.activate_policy.assert_not_called()
        client.deactivate_policy.assert_not_called()
        ctx_elicit_accept_true.elicit.assert_not_called()
        assert len(executor.requests) == 1
        assert "warning" not in result

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_lifecycle_error_returns_warning(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(status="ACTIVE")
        client, executor = _client(_okta_response(data, status="INACTIVE"), lifecycle_err=Exception("E0000006"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        assert [r["method"] for r in executor.requests] == ["PUT"]
        assert "changing its status failed: E0000006" in result["warning"]
        assert "activate_policy" in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_refetch_failure_reports_requested_status(self, mock_get_client, ctx_no_elicitation):
        data = _password_policy(status="ACTIVE")
        client, _ = _client(_okta_response(data, status="INACTIVE"), Exception("timeout"))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        assert result["status"] == "ACTIVE"
        assert "re-reading the policy failed" in result["warning"]

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_replace_error_skips_lifecycle(self, mock_get_client, ctx_elicit_accept_true):
        client, _ = _client(Exception("E0000007 Not found"))
        mock_get_client.return_value = client

        result = await update_policy(
            ctx=ctx_elicit_accept_true, policy_id=POLICY_ID, policy_data=_password_policy(status="INACTIVE")
        )

        assert result == {"error": "E0000007 Not found"}
        ctx_elicit_accept_true.elicit.assert_not_called()
        client.deactivate_policy.assert_not_called()

    @pytest.mark.asyncio
    @patch(PATCH_CLIENT)
    async def test_group_scope_reset_on_update_returns_warning(self, mock_get_client, ctx_no_elicitation):
        """The customer's report: an update put a group-scoped policy back to Everyone."""
        data = _password_policy()
        client, _ = _client(_okta_response(data, groups=["00gEVERYONE000000000"]))
        mock_get_client.return_value = client

        result = await update_policy(ctx=ctx_no_elicitation, policy_id=POLICY_ID, policy_data=data)

        assert "conditions.people.groups.include" in result["warning"]
