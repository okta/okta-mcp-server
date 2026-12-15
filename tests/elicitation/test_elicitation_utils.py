# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for okta_mcp_server.utils.elicitation."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from okta_mcp_server.utils.elicitation import (
    DeactivateConfirmation,
    DeleteConfirmation,
    elicit_or_fallback,
    supports_elicitation,
)

# ---- Schema tests ---------------------------------------------------------


class TestDeleteConfirmationSchema:
    def test_explicit_true(self):
        obj = DeleteConfirmation(confirm=True)
        assert obj.confirm is True

    def test_json_schema_has_description(self):
        schema = DeleteConfirmation.model_json_schema()
        assert "confirm" in schema["properties"]
        assert "description" in schema["properties"]["confirm"]

    def test_only_primitive_fields(self):
        """Elicitation schemas must only contain primitive types."""
        for name, field in DeleteConfirmation.model_fields.items():
            assert field.annotation in (bool, str, int, float), (
                f"Field {name} has non-primitive type {field.annotation}"
            )


class TestDeactivateConfirmationSchema:
    def test_explicit_true(self):
        obj = DeactivateConfirmation(confirm=True)
        assert obj.confirm is True


# ---- supports_elicitation -------------------------------------------------

class TestSupportsElicitation:
    def test_returns_true_when_capability_present(self, ctx_elicit_accept_true):
        assert supports_elicitation(ctx_elicit_accept_true) is True

    def test_returns_false_when_capability_absent(self, ctx_no_elicitation):
        assert supports_elicitation(ctx_no_elicitation) is False

    def test_returns_false_when_session_missing(self):
        ctx = MagicMock()
        ctx.request_context.session = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_when_client_params_missing(self):
        ctx = MagicMock()
        ctx.request_context.session.client_params = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_when_capabilities_missing(self):
        ctx = MagicMock()
        ctx.request_context.session.client_params.capabilities = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_on_exception(self):
        ctx = MagicMock()
        ctx.request_context = property(lambda self: (_ for _ in ()).throw(RuntimeError))
        # Any exception → False
        assert supports_elicitation(ctx) is False


# ---- elicit_or_fallback ---------------------------------------------------

class TestElicitOrFallback:
    """Happy paths — a client that can ask, and a human who answers."""

    @pytest.mark.asyncio
    async def test_accept_confirmed(self, ctx_elicit_accept_true):
        outcome = await elicit_or_fallback(
            ctx_elicit_accept_true, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is True
        assert outcome.used_elicitation is True
        assert outcome.refused is False
        assert outcome.fallback_response is None

    @pytest.mark.asyncio
    async def test_accept_not_confirmed(self, ctx_elicit_accept_false):
        outcome = await elicit_or_fallback(
            ctx_elicit_accept_false, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.used_elicitation is True

    @pytest.mark.asyncio
    async def test_decline(self, ctx_elicit_decline):
        outcome = await elicit_or_fallback(
            ctx_elicit_decline, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.used_elicitation is True

    @pytest.mark.asyncio
    async def test_cancel(self, ctx_elicit_cancel):
        outcome = await elicit_or_fallback(
            ctx_elicit_cancel, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.used_elicitation is True

    @pytest.mark.asyncio
    async def test_deactivate_schema(self, ctx_elicit_accept_true):
        outcome = await elicit_or_fallback(
            ctx_elicit_accept_true, "Deactivate?", DeactivateConfirmation, tool_name="deactivate_thing"
        )
        assert outcome.confirmed is True
        assert outcome.used_elicitation is True


class TestFailClosed:
    """Inability to ask a human must never be read as consent.

    Previously ``auto_confirm_on_fallback=True`` returned ``confirmed=True`` down
    each of these three paths, so the confirmation was weakest exactly where the
    client was least able to show it to a person.
    """

    @pytest.mark.asyncio
    async def test_refuses_when_client_cannot_elicit(self, ctx_no_elicitation):
        outcome = await elicit_or_fallback(
            ctx_no_elicitation, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.refused is True
        assert outcome.used_elicitation is False

    @pytest.mark.asyncio
    async def test_refuses_on_generic_exception(self, ctx_elicit_exception):
        outcome = await elicit_or_fallback(
            ctx_elicit_exception, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.refused is True

    @pytest.mark.asyncio
    async def test_refuses_on_mcp_error_method_not_found(self, ctx_elicit_mcp_error_method_not_found):
        outcome = await elicit_or_fallback(
            ctx_elicit_mcp_error_method_not_found, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.refused is True

    @pytest.mark.asyncio
    async def test_refuses_on_other_mcp_error(self, ctx_elicit_mcp_error_other):
        outcome = await elicit_or_fallback(
            ctx_elicit_mcp_error_other, "Delete?", DeleteConfirmation, tool_name="delete_thing"
        )
        assert outcome.confirmed is False
        assert outcome.refused is True

    @pytest.mark.asyncio
    async def test_refusal_payload_states_nothing_happened(self, ctx_no_elicitation):
        """An LLM relaying this must not imply the change was made."""
        outcome = await elicit_or_fallback(
            ctx_no_elicitation, "Delete group X?", DeleteConfirmation, tool_name="delete_group"
        )
        payload = outcome.fallback_response
        assert payload["performed"] is False
        assert payload["confirmation_unavailable"] is True
        assert payload["tool"] == "delete_group"
        assert payload["pending_action"] == "Delete group X?"

    @pytest.mark.asyncio
    async def test_there_is_no_deferral_path(self, ctx_no_elicitation):
        """Every tool refuses — none defers to a confirm_* companion.

        The deferral used to route the model to a second tool that accepted
        ``confirmation="DELETE"`` as ordinary input, which the model could
        supply itself. ``fallback_payload`` has been removed, so passing one is
        now a TypeError rather than a supported escape hatch.
        """
        with pytest.raises(TypeError):
            await elicit_or_fallback(
                ctx_no_elicitation, "Delete?", DeleteConfirmation,
                tool_name="delete_group",
                fallback_payload={"tool_to_use": "confirm_delete_group"},
            )

    @pytest.mark.asyncio
    async def test_every_unobtainable_outcome_is_a_refusal(self, ctx_no_elicitation):
        """No caller can opt out of the refusal, whatever tool it is."""
        for tool in ("delete_group", "delete_application", "delete_brand"):
            outcome = await elicit_or_fallback(
                ctx_no_elicitation, "Delete?", DeleteConfirmation, tool_name=tool
            )
            assert outcome.refused is True, tool
            assert outcome.confirmed is False, tool
            assert outcome.fallback_response["performed"] is False, tool
