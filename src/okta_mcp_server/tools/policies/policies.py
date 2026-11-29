# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from loguru import logger
from mcp.server.fastmcp import Context

import okta.models as okta_models
from okta.models.policy_rule import PolicyRule

from okta_mcp_server.server import mcp
from okta_mcp_server.utils.client import get_okta_client
from okta_mcp_server.utils.elicitation import DeactivateConfirmation, DeleteConfirmation, elicit_or_fallback
from okta_mcp_server.utils.pagination import build_query_params, create_paginated_response, extract_after_cursor, paginate_all_results
from okta_mcp_server.utils.messages import (
    DEACTIVATE_POLICY,
    DEACTIVATE_POLICY_RULE,
    DELETE_POLICY,
    DELETE_POLICY_RULE,
)
from okta_mcp_server.utils.scope_guard import require_scopes
from okta_mcp_server.utils.serialization import json_response, none_body_error
from okta_mcp_server.utils.validation import validate_ids


# ---------------------------------------------------------------------------
# Policy create / replace helpers
# ---------------------------------------------------------------------------
#
# create_policy / update_policy send ``policy_data`` to Okta as given, through
# the SDK's request executor, instead of through ``client.create_policy`` /
# ``client.replace_policy``:
#
# * Those SDK methods coerce a dict to the base ``Policy`` model, which has no
#   ``conditions`` or ``settings`` fields, so both were silently dropped. With
#   no group condition, Okta scopes the policy to "Everyone".
# * The typed subclasses are not a safe substitute: ``AccessPolicy`` cannot
#   deserialize Okta's own response (``_embedded.resourceType``),
#   ``DeviceSignalCollectionPolicy`` rejects its own type value, and
#   ``PasswordPolicy`` injects complexity defaults the caller didn't send --
#   which a full-replace PUT would then write to the org.
#
# Okta also ignores ``status`` in the request body: create honours only the
# ``activate`` query parameter, and replace keeps the current status. The tools
# apply the requested status through those APIs and then verify the result.

_VALID_POLICY_STATUSES = ("ACTIVE", "INACTIVE")


def _requested_policy_status(policy_data: Dict[str, Any]) -> Optional[str]:
    """Return the requested ``status`` upper-cased, or ``None`` if omitted.

    Raises:
        ValueError: If ``status`` is present but is not ACTIVE or INACTIVE.
    """
    raw = policy_data.get("status")
    if raw is None:
        return None
    status = str(raw).strip().upper()
    if status not in _VALID_POLICY_STATUSES:
        raise ValueError(
            f"Invalid policy: unsupported 'status' value {raw!r}. "
            f"Set 'status' to one of: {', '.join(_VALID_POLICY_STATUSES)}, or omit it."
        )
    return status


def _normalised_policy_body(policy_data: Dict[str, Any], *, require_type: bool) -> Dict[str, Any]:
    """Validate ``policy_data`` and return the request body to send.

    ``type`` and ``status`` are upper-cased; every other field is passed
    through unchanged. The caller's dict is not mutated.

    Raises:
        ValueError: If ``type`` is required but missing, or ``status`` is invalid.
    """
    if not isinstance(policy_data, dict):
        raise ValueError("Invalid policy: policy_data must be an object.")
    body = dict(policy_data)
    raw_type = body.get("type")
    if raw_type:
        body["type"] = str(raw_type).strip().upper()
    elif require_type:
        raise ValueError(
            "Invalid policy: policy_data is missing the required 'type' field (for example "
            "PASSWORD, OKTA_SIGN_ON, ACCESS_POLICY, MFA_ENROLL, PROFILE_ENROLLMENT)."
        )
    status = _requested_policy_status(body)
    if status is not None:
        body["status"] = status
    return body


async def _policy_request(
    client: Any, method: str, url: str, body: Optional[Dict[str, Any]] = None
) -> Tuple[Optional[Dict[str, Any]], Optional[Any]]:
    """Send a policy request through the SDK's request executor, bypassing model coercion.

    The body is forwarded verbatim (``keep_empty_params=True``), so values such
    as ``"exclude": []`` reach Okta as sent.

    Returns:
        ``(parsed_body, error)``. ``parsed_body`` is ``None`` when the body is
        empty or ``error`` is set.
    """
    executor = client.get_request_executor()
    request, err = await executor.create_request(
        method=method, url=url, body=body, headers={}, oauth=False, keep_empty_params=True
    )
    if err:
        return None, err
    _, response_body, err = await executor.execute(request)
    if err:
        return None, err
    return (json.loads(response_body) if response_body else None), None


def _policy_url(policy_id: Optional[str] = None, **query: str) -> str:
    url = "/api/v1/policies"
    if policy_id is not None:
        url += "/" + quote(policy_id, safe="")
    if query:
        url += "?" + "&".join(f"{k}={v}" for k, v in query.items())
    return url


def _group_ids(policy: Dict[str, Any], key: str) -> Optional[List[str]]:
    groups = ((policy.get("conditions") or {}).get("people") or {}).get("groups") or {}
    value = groups.get(key)
    return None if value is None else sorted(value)


def _policy_mismatches(requested: Dict[str, Any], actual: Dict[str, Any]) -> List[str]:
    """Describe every requested status / group-scope value the returned policy doesn't have."""
    problems = []
    want_status = requested.get("status")
    if want_status is not None and actual.get("status") != want_status:
        problems.append(f"status: requested {want_status}, got {actual.get('status')}")
    for key in ("include", "exclude"):
        want = _group_ids(requested, key)
        if want is None:
            continue
        got = _group_ids(actual, key) or []
        if want != got:
            problems.append(f"conditions.people.groups.{key}: requested {want}, got {got}")
    return problems


def _with_mismatch_warning(
    requested: Dict[str, Any], actual: Dict[str, Any], note: str = ""
) -> Dict[str, Any]:
    """Return ``actual``, plus a ``warning`` if it differs from what was requested."""
    problems = _policy_mismatches(requested, actual)
    if not problems and not note:
        return actual
    parts = []
    if problems:
        parts.append("The policy Okta returned does not match the request: " + "; ".join(problems) + ".")
    if note:
        parts.append(note)
    if any(p.startswith("status:") for p in problems):
        fix = "activate_policy" if requested.get("status") == "ACTIVE" else "deactivate_policy"
        parts.append(f"Call {fix}(policy_id={actual.get('id')!r}) to set the status.")
    message = " ".join(parts)
    logger.warning(message)
    return {**actual, "warning": message}


# Mapping from Okta policy rule type → typed SDK model class.
# The base PolicyRule model silently drops type-specific fields like `actions` and
# `conditions`, causing 400 API errors ("Expecting an action but none were found").
# Each typed subclass preserves those fields.
_POLICY_RULE_MODEL_MAP: Dict[str, Any] = {
    "SIGN_ON": okta_models.OktaSignOnPolicyRule,
    "PASSWORD": okta_models.PasswordPolicyRule,
    "ACCESS_POLICY": okta_models.AccessPolicyRule,
    "PROFILE_ENROLLMENT": okta_models.ProfileEnrollmentPolicyRule,
    "MFA_ENROLL": okta_models.AuthenticatorEnrollmentPolicyRule,
    "IDP_DISCOVERY": okta_models.IdpDiscoveryPolicyRule,
    "DEVICE_SIGNAL_COLLECTION": okta_models.DeviceSignalCollectionPolicyRule,
    "ENTITY_RISK": okta_models.EntityRiskPolicyRule,
    "POST_AUTH_SESSION": okta_models.PostAuthSessionPolicyRule,
}


def _build_policy_rule_model(rule_data: Dict[str, Any]) -> Any:
    """Convert a plain dict to the appropriate typed Okta SDK PolicyRule model.

    The base PolicyRule model lacks type-specific fields such as `actions` and
    `conditions`. Without this mapping those fields are silently dropped, causing
    Okta API 400 errors like "Expecting an action but none were found".
    """
    rule_type = str(rule_data.get("type", "")).upper()
    model_cls = _POLICY_RULE_MODEL_MAP.get(rule_type, PolicyRule)
    logger.debug(f"Using model class '{model_cls.__name__}' for rule type '{rule_type}'")
    return model_cls.from_dict(rule_data)


@mcp.tool()
@require_scopes("okta.policies.read")
@json_response
async def list_policies(
    ctx: Context,
    type: str,
    status: Optional[str] = None,
    q: Optional[str] = None,
    limit: Optional[int] = None,
    after: Optional[str] = None,
    fetch_all: bool = False,
) -> Dict[str, Any]:
    """List all the policies from the Okta organization with pagination support.

    Parameters:
        type (str, required): Specifies the type of policy to return. Available policy types are:
            OKTA_SIGN_ON, PASSWORD, MFA_ENROLL, IDP_DISCOVERY, ACCESS_POLICY,
            PROFILE_ENROLLMENT, POST_AUTH_SESSION, ENTITY_RISK
        status (str, optional): Refines the query by the status of the policy - ACTIVE or INACTIVE.
        q (str, optional): A query string to search policies by name.
        limit (int, optional): Number of results to return per page (min 20, max 100). Default: 20.
        after (str, optional): Pagination cursor for the next page of policies.
        fetch_all (bool, optional): If True, automatically fetch all pages. Default: False.

    Returns:
        Dict containing:
            - items (List[Dict]): List of policy dictionaries
            - total_fetched (int): Number of policies returned
            - has_more (bool): Whether more results are available
            - next_cursor (str | None): Cursor for the next page
            - fetch_all_used (bool): Whether fetch_all was used
            - pagination_info (Dict): Detailed pagination metadata (when fetch_all=True)
            - error (str): Error message if the operation fails
    """
    logger.info("Listing policies from Okta organization")
    logger.debug(f"Type: '{type}', Status: '{status}', Q: '{q}', fetch_all: {fetch_all}, after: '{after}', limit: {limit}")

    if limit is None:
        limit = 20

    # Validate limit parameter range
    if limit < 20:
        logger.warning(f"Limit {limit} is below minimum (20), setting to 20")
        limit = 20
    elif limit > 100:
        logger.warning(f"Limit {limit} exceeds maximum (100), setting to 100")
        limit = 100

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        okta_client = await get_okta_client(manager)
        effective_limit = 100 if fetch_all else limit
        params = build_query_params(q=q, after=after, limit=effective_limit)
        if "limit" in params:
            params["limit"] = str(params["limit"])
        params["type"] = type
        if status:
            params["status"] = status

        logger.debug("Calling Okta API to list policies")
        policies, response, err = await okta_client.list_policies(**params)

        if err:
            logger.error(f"Error listing policies: {err}")
            return {"error": str(err)}

        if not policies:
            logger.info("No policies found")
            return create_paginated_response([], response, fetch_all_used=fetch_all)

        _has_more = (hasattr(response, "has_next") and response.has_next()) or bool(extract_after_cursor(response))
        if fetch_all and response and _has_more:
            logger.info(f"fetch_all=True, auto-paginating from initial {len(policies)} policies")

            async def _next_page(cursor):
                p = {k: v for k, v in params.items() if k != "after"}
                p["after"] = cursor
                return await okta_client.list_policies(**p)

            async def _on_page(pages, total):
                logger.info(f"[list_policies] Page {pages} fetched — {total} policies so far")

            all_policies, pagination_info = await paginate_all_results(
                response, policies, next_page_fn=_next_page, on_page=_on_page
            )
            logger.info(f"Successfully retrieved {len(all_policies)} policies across {pagination_info['pages_fetched']} pages")
            return create_paginated_response(all_policies, response, fetch_all_used=True, pagination_info=pagination_info)

        logger.info(f"Successfully retrieved {len(policies)} policies")
        return create_paginated_response(policies, response, fetch_all_used=fetch_all)

    except Exception as e:
        logger.error(f"Exception listing policies: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.read")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def get_policy(ctx: Context, policy_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a specific policy by ID.

    Parameters:
        policy_id (str, required): The ID of the policy to retrieve.

    Returns:
        Dict containing the policy details.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        policy, _, err = await okta_client.get_policy(policy_id)

        if err:
            logger.error(f"Error getting policy {policy_id}: {err}")
            return {"error": str(err)}

        if policy is None:
            return none_body_error(
                "get_policy",
                f"retrieving policy {policy_id!r}",
                "Verify the ID with list_policies(type=...).",
            )

        return policy

    except Exception as e:
        logger.error(f"Exception getting policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@json_response
async def create_policy(ctx: Context, policy_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Create a new policy.

    Parameters:
        policy_data (dict, required): The policy configuration containing:
            - type (str, required): Policy type (OKTA_SIGN_ON, PASSWORD, MFA_ENROLL, ACCESS_POLICY, PROFILE_ENROLLMENT,
            POST_AUTH_SESSION, ENTITY_RISK, DEVICE_SIGNAL_COLLECTION)
            - name (str, required): Policy name
            - description (str, optional): Policy description
            - status (str, optional): ACTIVE (default) or INACTIVE. Okta ignores
              ``status`` in the request body, so INACTIVE is applied by creating
              the policy with ``activate=false``.
            - priority (int, optional): Priority of the policy
            - conditions (dict, optional): Policy conditions. Scope the policy
              with ``{"people": {"groups": {"include": ["<groupId>", ...]}}}``.
              If no group is given, Okta applies the policy to the "Everyone"
              group.
            - settings (dict, optional): Policy-specific settings

        The body is sent to Okta as given (``type`` and ``status`` are
        upper-cased), so any field Okta accepts for the policy type is kept.

    Example (PASSWORD policy, inactive, scoped to one group)::

        {
            "type": "PASSWORD",
            "name": "Contractors password policy",
            "status": "INACTIVE",
            "conditions": {"people": {"groups": {"include": ["00g1abcd2EFGH3ijk4l5"]}}},
            "settings": {"password": {"complexity": {"minLength": 12}}},
        }

    Returns:
        Dict containing the created policy details, or an ``error`` key on
        failure. If the created policy's ``status`` or
        ``conditions.people.groups`` differs from the request, the policy is
        returned with a ``warning`` key describing each difference.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        body = _normalised_policy_body(policy_data, require_type=True)
        query = {"activate": "false"} if body.get("status") == "INACTIVE" else {}
        policy, err = await _policy_request(okta_client, "POST", _policy_url(**query), body)

        if err:
            logger.error(f"Error creating policy: {err}")
            return {"error": str(err)}

        if policy is None:
            return none_body_error(
                "create_policy",
                f"creating policy {body.get('name', 'N/A')!r}",
                "Use list_policies(type=...) to confirm and retrieve the new policy.",
            )

        return _with_mismatch_warning(body, policy)

    except Exception as e:
        logger.error(f"Exception creating policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def update_policy(ctx: Context, policy_id: str, policy_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Update an existing policy.

    This is a full replace (HTTP PUT), not a partial patch: send the complete
    policy. Fields left out -- including ``conditions`` -- are reset, and a
    policy with no group condition applies to the "Everyone" group. Retrieve
    the current policy with get_policy() first and modify that.

    Parameters:
        policy_id (str, required): The ID of the policy to update.
        policy_data (dict, required): The complete policy configuration, in the
            same shape as create_policy (``type``, ``name``, ``conditions``,
            ``settings``, ...). The body is sent to Okta as given.
            - status (str, optional): ACTIVE or INACTIVE. If omitted, the
              policy keeps its current status. Okta ignores ``status`` in the
              replace body, so when it differs from the policy's status after
              the replace, this tool activates or deactivates the policy.
              Deactivating asks the user for confirmation first, exactly like
              deactivate_policy; if confirmation isn't given, the policy is
              still replaced but keeps its current status, and a ``warning``
              says so.

    Returns:
        Dict containing the updated policy details, or an ``error`` key on
        failure. If the final ``status`` or ``conditions.people.groups``
        differs from the request, the policy is returned with a ``warning``
        key describing each difference.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        body = _normalised_policy_body(policy_data, require_type=False)
        policy, err = await _policy_request(okta_client, "PUT", _policy_url(policy_id), body)

        if err:
            logger.error(f"Error updating policy {policy_id}: {err}")
            return {"error": str(err)}

        if policy is None:
            return none_body_error(
                "update_policy",
                f"updating policy {policy_id!r}",
                "Re-fetch with get_policy() to confirm the current state.",
            )

        requested = body.get("status")
        if requested is None or policy.get("status") == requested:
            return _with_mismatch_warning(body, policy)

        # The replace succeeded but left the status unchanged; apply it with
        # the lifecycle call. Deactivating goes through the same confirmation
        # as the deactivate_policy tool, so update_policy can't be used to
        # deactivate a policy without it.
        if requested == "INACTIVE":
            outcome = await elicit_or_fallback(
                ctx,
                message=DEACTIVATE_POLICY.format(policy_id=policy_id),
                schema=DeactivateConfirmation,
                auto_confirm_on_fallback=True,
            )
            if not outcome.confirmed:
                logger.info(f"Deactivation after replace not confirmed for policy {policy_id}")
                return _with_mismatch_warning(
                    body, policy, "The policy was replaced, but deactivation was not confirmed, so it is still ACTIVE."
                )
            lifecycle = okta_client.deactivate_policy
        else:
            lifecycle = okta_client.activate_policy

        logger.info(f"Setting policy {policy_id} to {requested} after replace")
        lifecycle_err = (await lifecycle(policy_id))[-1]
        if lifecycle_err:
            logger.error(f"Error setting status {requested} on policy {policy_id}: {lifecycle_err}")
            return _with_mismatch_warning(
                body, policy, f"The policy was replaced, but changing its status failed: {lifecycle_err}."
            )

        refreshed, get_err = await _policy_request(okta_client, "GET", _policy_url(policy_id))
        if get_err or refreshed is None:
            logger.warning(f"Could not re-fetch policy {policy_id} after setting status: {get_err}")
            return {
                **policy,
                "status": requested,
                "warning": (
                    f"Status was set to {requested}, but re-reading the policy failed, so the other fields are "
                    "from the replace response. Use get_policy() to confirm."
                ),
            }

        return _with_mismatch_warning(body, refreshed)

    except Exception as e:
        logger.error(f"Exception updating policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def delete_policy(ctx: Context, policy_id: str) -> Dict[str, Any]:
    """Delete a policy.

    The user will be asked for confirmation before the deletion proceeds.

    Parameters:
        policy_id (str, required): The ID of the policy to delete.

    Returns:
        Dict with success status.
    """
    logger.warning(f"Deletion requested for policy {policy_id}")

    outcome = await elicit_or_fallback(
        ctx,
        message=DELETE_POLICY.format(policy_id=policy_id),
        schema=DeleteConfirmation,
        auto_confirm_on_fallback=True,
    )

    if not outcome.confirmed:
        logger.info(f"Policy deletion cancelled for {policy_id}")
        return {"message": "Policy deletion cancelled by user."}

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        okta_client = await get_okta_client(manager)
        result = await okta_client.delete_policy(policy_id)
        err = result[-1]

        if err:
            logger.error(f"Error deleting policy {policy_id}: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Policy {policy_id} deleted successfully"}

    except Exception as e:
        logger.error(f"Exception deleting policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def activate_policy(ctx: Context, policy_id: str) -> Dict[str, Any]:
    """Activate a policy.

    Parameters:
        policy_id (str, required): The ID of the policy to activate.

    Returns:
        Dict with success status.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        result = await okta_client.activate_policy(policy_id)
        err = result[-1]

        if err:
            logger.error(f"Error activating policy {policy_id}: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Policy {policy_id} activated successfully"}

    except Exception as e:
        logger.error(f"Exception activating policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def deactivate_policy(ctx: Context, policy_id: str) -> Dict[str, Any]:
    """Deactivate a policy.

    The user will be asked for confirmation before the deactivation proceeds.

    Parameters:
        policy_id (str, required): The ID of the policy to deactivate.

    Returns:
        Dict with success status.
    """
    logger.info(f"Deactivation requested for policy {policy_id}")

    outcome = await elicit_or_fallback(
        ctx,
        message=DEACTIVATE_POLICY.format(policy_id=policy_id),
        schema=DeactivateConfirmation,
        auto_confirm_on_fallback=True,
    )

    if not outcome.confirmed:
        logger.info(f"Policy deactivation cancelled for {policy_id}")
        return {"message": "Policy deactivation cancelled by user."}

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        okta_client = await get_okta_client(manager)
        result = await okta_client.deactivate_policy(policy_id)
        err = result[-1]

        if err:
            logger.error(f"Error deactivating policy {policy_id}: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Policy {policy_id} deactivated successfully"}

    except Exception as e:
        logger.error(f"Exception deactivating policy: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.read")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def list_policy_rules(
    ctx: Context,
    policy_id: str,
    after: Optional[str] = None,
    fetch_all: bool = False,
) -> Dict[str, Any]:
    """List all rules for a specific policy with pagination support.

    Parameters:
        policy_id (str, required): The ID of the policy.
        after (str, optional): Pagination cursor for the next page of rules.
        fetch_all (bool, optional): If True, automatically fetch all pages. Default: False.

    Returns:
        Dict containing:
            - items (List[Dict]): List of policy rule dictionaries
            - total_fetched (int): Number of rules returned
            - has_more (bool): Whether more results are available
            - next_cursor (str | None): Cursor for the next page
            - fetch_all_used (bool): Whether fetch_all was used
            - pagination_info (Dict): Detailed pagination metadata (when fetch_all=True)
            - error (str): Error message if the operation fails
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        params = {}
        if after:
            params["after"] = after

        rules, resp, err = await okta_client.list_policy_rules(policy_id, **params)

        if err:
            logger.error(f"Error listing policy rules: {err}")
            return {"error": str(err)}

        if not rules:
            logger.info("No policy rules found")
            return create_paginated_response([], resp, fetch_all_used=fetch_all)

        _has_more = (hasattr(resp, "has_next") and resp.has_next()) or bool(extract_after_cursor(resp))
        if fetch_all and resp and _has_more:
            logger.info(f"fetch_all=True, auto-paginating from initial {len(rules)} policy rules")

            async def _next_page(cursor):
                return await okta_client.list_policy_rules(policy_id, after=cursor)

            async def _on_page(pages, total):
                logger.info(f"[list_policy_rules] Page {pages} fetched — {total} rules so far")

            all_rules, pagination_info = await paginate_all_results(
                resp, rules, next_page_fn=_next_page, on_page=_on_page
            )
            logger.info(f"Successfully retrieved {len(all_rules)} rules across {pagination_info['pages_fetched']} pages")
            return create_paginated_response(all_rules, resp, fetch_all_used=True, pagination_info=pagination_info)

        logger.info(f"Successfully retrieved {len(rules)} policy rules")
        return create_paginated_response(rules, resp, fetch_all_used=fetch_all)

    except Exception as e:
        logger.error(f"Exception listing policy rules: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.read")
@validate_ids("policy_id", "rule_id", error_return_type="dict")
@json_response
async def get_policy_rule(ctx: Context, policy_id: str, rule_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a specific policy rule.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_id (str, required): The ID of the rule.

    Returns:
        Dict containing the policy rule details.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        rule, _, err = await okta_client.get_policy_rule(policy_id, rule_id)

        if err:
            logger.error(f"Error getting policy rule: {err}")
            return {"error": str(err)}

        if rule is None:
            return none_body_error(
                "get_policy_rule",
                f"retrieving rule {rule_id!r} for policy {policy_id!r}",
                "Verify the IDs with list_policy_rules(policy_id=...).",
            )

        return rule

    except Exception as e:
        logger.error(f"Exception getting policy rule: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", error_return_type="dict")
@json_response
async def create_policy_rule(ctx: Context, policy_id: str, rule_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Create a new rule for a policy.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_data (dict, required): The rule configuration containing:
            - name (str, required): Rule name
            - priority (int, optional): Priority of the rule
            - status (str, optional): ACTIVE or INACTIVE
            - conditions (dict, optional): Rule conditions
            - actions (dict, optional): Rule actions

    Returns:
        Dict containing the created rule details.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        policy_rule = _build_policy_rule_model(rule_data)
        rule, _, err = await okta_client.create_policy_rule(policy_id, policy_rule)

        if err:
            logger.error(f"Error creating policy rule: {err}")
            return {"error": str(err)}

        if rule is None:
            return none_body_error(
                "create_policy_rule",
                f"creating rule {rule_data.get('name', 'N/A')!r} for policy {policy_id!r}",
                "Use list_policy_rules(policy_id=...) to confirm and retrieve the new rule.",
            )

        return rule

    except Exception as e:
        logger.error(f"Exception creating policy rule: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", "rule_id", error_return_type="dict")
@json_response
async def update_policy_rule(
    ctx: Context, policy_id: str, rule_id: str, rule_data: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """Update an existing policy rule.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_id (str, required): The ID of the rule to update.
        rule_data (dict, required): The updated rule configuration.

    Returns:
        Dict containing the updated rule details.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        policy_rule = _build_policy_rule_model(rule_data)
        rule, _, err = await okta_client.replace_policy_rule(policy_id, rule_id, policy_rule)

        if err:
            logger.error(f"Error updating policy rule: {err}")
            return {"error": str(err)}

        if rule is None:
            return none_body_error(
                "update_policy_rule",
                f"updating rule {rule_id!r} for policy {policy_id!r}",
                "Re-fetch with get_policy_rule() to confirm the current state.",
            )

        return rule

    except Exception as e:
        logger.error(f"Exception updating policy rule: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", "rule_id", error_return_type="dict")
@json_response
async def delete_policy_rule(ctx: Context, policy_id: str, rule_id: str) -> Dict[str, Any]:
    """Delete a policy rule.

    The user will be asked for confirmation before the deletion proceeds.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_id (str, required): The ID of the rule to delete.

    Returns:
        Dict with success status.
    """
    logger.warning(f"Deletion requested for policy rule {rule_id} in policy {policy_id}")

    outcome = await elicit_or_fallback(
        ctx,
        message=DELETE_POLICY_RULE.format(rule_id=rule_id, policy_id=policy_id),
        schema=DeleteConfirmation,
        auto_confirm_on_fallback=True,
    )

    if not outcome.confirmed:
        logger.info(f"Policy rule deletion cancelled for {rule_id}")
        return {"message": "Policy rule deletion cancelled by user."}

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        okta_client = await get_okta_client(manager)
        result = await okta_client.delete_policy_rule(policy_id, rule_id)
        err = result[-1]

        if err:
            logger.error(f"Error deleting policy rule: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Rule {rule_id} deleted successfully"}

    except Exception as e:
        logger.error(f"Exception deleting policy rule: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", "rule_id", error_return_type="dict")
@json_response
async def activate_policy_rule(ctx: Context, policy_id: str, rule_id: str) -> Dict[str, Any]:
    """Activate a policy rule.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_id (str, required): The ID of the rule to activate.

    Returns:
        Dict with success status.
    """
    manager = ctx.request_context.lifespan_context.okta_auth_manager
    okta_client = await get_okta_client(manager)

    try:
        result = await okta_client.activate_policy_rule(policy_id, rule_id)
        err = result[-1]

        if err:
            logger.error(f"Error activating policy rule: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Rule {rule_id} activated successfully"}

    except Exception as e:
        logger.error(f"Exception activating policy rule: {e}")
        return {"error": str(e)}


@mcp.tool()
@require_scopes("okta.policies.manage")
@validate_ids("policy_id", "rule_id", error_return_type="dict")
@json_response
async def deactivate_policy_rule(ctx: Context, policy_id: str, rule_id: str) -> Dict[str, Any]:
    """Deactivate a policy rule.

    Parameters:
        policy_id (str, required): The ID of the policy.
        rule_id (str, required): The ID of the rule to deactivate.

    Returns:
        Dict with success status.
    """
    logger.info(f"Deactivation requested for policy rule {rule_id} in policy {policy_id}")

    outcome = await elicit_or_fallback(
        ctx,
        message=DEACTIVATE_POLICY_RULE.format(rule_id=rule_id, policy_id=policy_id),
        schema=DeactivateConfirmation,
        auto_confirm_on_fallback=True,
    )

    if not outcome.confirmed:
        logger.info(f"Policy rule deactivation cancelled for {rule_id}")
        return {"message": "Policy rule deactivation cancelled by user."}

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        okta_client = await get_okta_client(manager)
        result = await okta_client.deactivate_policy_rule(policy_id, rule_id)
        err = result[-1]

        if err:
            logger.error(f"Error deactivating policy rule: {err}")
            return {"error": str(err)}

        return {"success": True, "message": f"Rule {rule_id} deactivated successfully"}

    except Exception as e:
        logger.error(f"Exception deactivating policy rule: {e}")
        return {"error": str(e)}
