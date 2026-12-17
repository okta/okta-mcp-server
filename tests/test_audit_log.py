# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for the confirmation audit trail.

Every confirmation decision must leave a machine-parseable record naming the
tool, the resource, and the outcome — so "who approved this" is answerable after
the fact. Fields are attached with ``logger.bind`` and therefore appear in
loguru's ``record.extra``, which the ``serialize=True`` sinks in ``server.py``
emit as discrete JSON keys.
"""

from __future__ import annotations

import pytest
from loguru import logger

from okta_mcp_server.utils.elicitation import (
    DeleteConfirmation,
    elicit_or_fallback,
)

USER_ID = "00u1234567890ABCDEF"


@pytest.fixture()
def audit_records():
    """Capture the ``extra`` payload of every audit record emitted."""
    captured: list[dict] = []

    def sink(message):
        extra = message.record["extra"]
        if extra.get("audit") == "confirmation":
            captured.append(extra)

    handler_id = logger.add(sink, level="INFO")
    try:
        yield captured
    finally:
        logger.remove(handler_id)


async def _run(ctx, tool_name="deactivate_user", **kwargs):
    return await elicit_or_fallback(
        ctx, "Deactivate user?", DeleteConfirmation,
        tool_name=tool_name, resource=USER_ID, **kwargs,
    )


class TestAuditRecordShape:
    @pytest.mark.asyncio
    async def test_approval_is_recorded(self, ctx_elicit_accept_true, audit_records):
        await _run(ctx_elicit_accept_true)

        assert len(audit_records) == 1
        record = audit_records[0]
        assert record["decision"] == "approved"
        assert record["tool"] == "deactivate_user"
        assert record["resource"] == USER_ID
        assert record["used_elicitation"] is True

    @pytest.mark.asyncio
    async def test_every_field_needed_to_attribute_the_decision(self, ctx_elicit_accept_true, audit_records):
        await _run(ctx_elicit_accept_true)

        assert {"audit", "tool", "resource", "decision", "used_elicitation"} <= set(
            audit_records[0]
        )


class TestDecisionValues:
    @pytest.mark.asyncio
    async def test_human_said_no_is_declined(self, ctx_elicit_accept_false, audit_records):
        await _run(ctx_elicit_accept_false)
        assert audit_records[0]["decision"] == "declined"

    @pytest.mark.asyncio
    async def test_explicit_decline_is_declined(self, ctx_elicit_decline, audit_records):
        await _run(ctx_elicit_decline)
        assert audit_records[0]["decision"] == "declined"

    @pytest.mark.asyncio
    async def test_unobtainable_is_refused(self, ctx_no_elicitation, audit_records):
        await _run(ctx_no_elicitation)

        record = audit_records[0]
        assert record["decision"] == "refused"
        assert record["used_elicitation"] is False

    @pytest.mark.asyncio
    async def test_legacy_deferral_is_no_longer_a_decision(self, ctx_no_elicitation, audit_records):
        """The ``deferred`` outcome routed to a model-callable
        confirm tool and has been removed. ``delete_group`` now records a
        refusal like every other destructive tool."""
        await _run(ctx_no_elicitation, tool_name="delete_group")

        assert audit_records[0]["decision"] == "refused"
        assert all(r["decision"] != "deferred" for r in audit_records)

    @pytest.mark.asyncio
    async def test_elicitation_failure_is_refused(self, ctx_elicit_exception, audit_records):
        await _run(ctx_elicit_exception)
        assert audit_records[0]["decision"] == "refused"


class TestNoSilentDecisions:
    """The property that matters: no path reaches an outcome without a record."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "fixture_name",
        [
            "ctx_elicit_accept_true",
            "ctx_elicit_accept_false",
            "ctx_elicit_decline",
            "ctx_elicit_cancel",
            "ctx_no_elicitation",
            "ctx_elicit_exception",
            "ctx_elicit_mcp_error_method_not_found",
            "ctx_elicit_mcp_error_other",
        ],
    )
    async def test_exactly_one_record_per_decision(self, fixture_name, audit_records, request):
        ctx = request.getfixturevalue(fixture_name)

        await _run(ctx)

        assert len(audit_records) == 1, f"{fixture_name} produced {len(audit_records)} audit records"
