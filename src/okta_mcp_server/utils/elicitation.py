# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Elicitation utilities for the Okta Open Source MCP Server.

Provides shared Pydantic schemas, capability detection, and a helper for
requesting human confirmation before privileged operations via the MCP
elicitation protocol.

Fail-closed contract
--------------------
Confirmation is a **security control**, so the absence of a way to ask is
treated as a refusal rather than as consent.

This module previously accepted ``auto_confirm_on_fallback=True``, which
returned a confirmed outcome without asking anyone whenever the client did not
advertise elicitation support — meaning the check was weakest precisely where a
human was least able to see it.  It also triggered on ``McpError`` and on *any*
exception, giving three independent paths to implicit consent.  That parameter
has been removed.

A second, model-callable "confirm" tool is **not** an acceptable substitute.
``confirm_delete_group`` and ``confirm_delete_application`` previously accepted
``confirmation="DELETE"`` as ordinary tool input, with no pending-request state
binding the approval to a resource — so the model could call them directly and
delete without a human ever being asked. Both have been removed,
along with the deferral path that routed to them.

The behaviour is now:

* Client supports elicitation → the human is shown a form and decides.
* Client does not, or the attempt fails → the operation is **refused** and no
  Okta API call is made.

Every decision is written to the audit log — see :func:`_audit`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from loguru import logger
from mcp.server.elicitation import AcceptedElicitation, DeclinedElicitation
from mcp.server.fastmcp import Context
from mcp.shared.exceptions import McpError
from mcp.types import METHOD_NOT_FOUND
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Shared Pydantic schemas for elicitation prompts
# ---------------------------------------------------------------------------


class DeleteConfirmation(BaseModel):
    """Schema presented to the user when a deletion is requested."""

    confirm: bool = Field(
        ...,
        description="Set to true to confirm the deletion. This action cannot be undone.",
    )


class DeactivateConfirmation(BaseModel):
    """Schema presented to the user when a deactivation is requested."""

    confirm: bool = Field(
        ...,
        description="Set to true to confirm the deactivation.",
    )


# ---------------------------------------------------------------------------
# Elicitation result wrapper
# ---------------------------------------------------------------------------

@dataclass
class ElicitationOutcome:
    """Normalised result of a confirmation attempt.

    Attributes:
        confirmed: ``True`` only when consent was actually obtained — either the
                 user accepted with ``confirm=True``.  Never inferred from a
                 client's inability to ask.
        used_elicitation: ``True`` if the MCP elicitation protocol was used.
        refused: ``True`` when confirmation could not be obtained and the
                 operation was blocked.  ``fallback_response`` then holds the
                 caller-facing refusal payload.
        fallback_response: The caller-facing refusal payload the tool should
                 return instead of acting, built by :func:`build_refusal`.
    """

    confirmed: bool
    used_elicitation: bool
    refused: bool = False
    fallback_response: Optional[dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------

def _audit(
    tool_name: str,
    resource: Optional[str],
    decision: str,
    *,
    used_elicitation: bool,
    detail: Optional[str] = None,
) -> None:
    """Record a confirmation decision for non-repudiation.

    Fields are attached via ``logger.bind`` so they land in loguru's
    ``record.extra`` and are emitted as discrete JSON keys by the
    ``serialize=True`` sinks configured in ``server.py`` — i.e. the audit trail
    is machine-parseable rather than only human-readable.

    ``decision`` is one of:
      ``approved`` — human accepted.
      ``declined`` — human said no (declined, cancelled, or confirm=False).
      ``refused`` — confirmation was unobtainable, so the operation was blocked.
    """
    logger.bind(
        audit="confirmation",
        tool=tool_name,
        resource=resource,
        decision=decision,
        used_elicitation=used_elicitation,
    ).info(
        f"[audit] confirmation {decision}: tool={tool_name} resource={resource}"
        + (f" ({detail})" if detail else "")
    )


# ---------------------------------------------------------------------------
# Capability detection
# ---------------------------------------------------------------------------

def supports_elicitation(ctx: Context) -> bool:
    """Return ``True`` if the connected MCP client advertised elicitation support."""
    try:
        session = ctx.request_context.session
        if session.client_params and session.client_params.capabilities:
            return session.client_params.capabilities.elicitation is not None
    except Exception as exc:
        logger.debug(f"supports_elicitation: exception encountered: {exc}")
    return False


# ---------------------------------------------------------------------------
# Refusal payload
# ---------------------------------------------------------------------------

def build_refusal(tool_name: str, message: str) -> dict[str, Any]:
    """Build the caller-facing payload for a blocked operation.

    Deliberately explicit that nothing happened (``performed: false``), since an
    LLM relaying this to a human must not imply the change was made. The
    remediation names the way out: use a client that can prompt.
    """
    return {
        "confirmation_unavailable": True,
        "performed": False,
        "error": (
            f"'{tool_name}' was not performed. This operation requires explicit human "
            "confirmation, and this MCP client cannot display a confirmation prompt. "
            "Confirmation cannot be assumed on the user's behalf."
        ),
        "tool": tool_name,
        "pending_action": message,
        "remediation": "Use an MCP client that supports the MCP elicitation protocol.",
    }


# ---------------------------------------------------------------------------
# Elicit-or-refuse helper
# ---------------------------------------------------------------------------

def _unobtainable(
    tool_name: str,
    resource: Optional[str],
    message: str,
    reason: str,
) -> ElicitationOutcome:
    """Handle "we could not ask a human" — refuse the operation.

    There is deliberately no deferral path.  A second tool that accepts a
    confirmation string as ordinary tool input cannot establish that a *human*
    supplied it, so the model can satisfy it directly.
    """
    logger.warning(f"{tool_name}: {reason} — refusing the operation (confirmation is required)")
    _audit(tool_name, resource, "refused", used_elicitation=False, detail=reason)
    return ElicitationOutcome(
        confirmed=False,
        used_elicitation=False,
        refused=True,
        fallback_response=build_refusal(tool_name, message),
    )


async def elicit_or_fallback(
    ctx: Context,
    message: str,
    schema: type[BaseModel],
    *,
    tool_name: str,
    resource: Optional[str] = None,
) -> ElicitationOutcome:
    """Request human confirmation, failing closed when it cannot be obtained.

    Parameters
    ----------
    ctx:
        The tool's ``Context`` instance.
    message:
        Human-readable prompt shown to the user.
    schema:
        A Pydantic ``BaseModel`` subclass describing the form fields.
    tool_name:
        The calling tool's name. Required — the audit record is meaningless
        without it.
    resource:
        Identifier of the object being acted on, for the audit record.

    Returns
    -------
    ElicitationOutcome
    """
    if not supports_elicitation(ctx):
        return _unobtainable(
            tool_name, resource, message, "client does not support elicitation"
        )

    try:
        result = await ctx.elicit(message=message, schema=schema)

        if isinstance(result, AcceptedElicitation) and result.data:
            confirmed = getattr(result.data, "confirm", False)
            logger.info(f"{tool_name}: elicitation accepted — confirm={confirmed}")
            _audit(
                tool_name, resource,
                "approved" if confirmed else "declined",
                used_elicitation=True,
            )
            return ElicitationOutcome(confirmed=confirmed, used_elicitation=True)

        if isinstance(result, DeclinedElicitation):
            logger.info(f"{tool_name}: elicitation declined by user")
            _audit(tool_name, resource, "declined", used_elicitation=True)
            return ElicitationOutcome(confirmed=False, used_elicitation=True)

        logger.warning(f"{tool_name}: elicitation returned unexpected result: {result}")
        _audit(tool_name, resource, "declined", used_elicitation=True, detail="unexpected result")
        return ElicitationOutcome(confirmed=False, used_elicitation=True)

    except McpError as exc:
        reason = (
            "client reported METHOD_NOT_FOUND for elicitation"
            if exc.error.code == METHOD_NOT_FOUND
            else f"MCP error during elicitation: {exc}"
        )
        return _unobtainable(tool_name, resource, message, reason)

    except Exception as exc:
        return _unobtainable(
            tool_name, resource, message, f"elicitation failed ({type(exc).__name__}: {exc})"
        )
