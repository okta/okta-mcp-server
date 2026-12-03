# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""MCP Tool Annotation mapping for the Okta Open Source MCP Server.

Every registered tool publishes ``readOnlyHint`` and ``destructiveHint`` in its
``tools/list`` definition, so a client can apply its own confirmation policy
*before* dispatching a call — independently of what the model decided to do.

What annotations are, and are not
---------------------------------
They are **hints**.  The MCP specification states that clients "MUST consider
tool annotations to be untrusted unless they come from trusted servers", and
client-side confirmation is a SHOULD rather than a MUST.  Publishing them
therefore substitutes *client* discretion for *model* discretion; it does not
remove discretion, and a client that ignores annotations gains nothing.

This is defence in depth.  It is **not** a server-side confirmation gate — that
is :mod:`okta_mcp_server.utils.elicitation`, which refuses the operation itself
and does not depend on any client honouring a hint.

Classification
--------------
``readOnlyHint`` follows directly from the scope suffix in
``TOOL_SCOPE_REGISTRY``: ``okta.<resource>.read`` is read-only,
``okta.<resource>.manage`` is not.

``destructiveHint`` does **not**.  The SDK defines it as "If true, the tool may
perform destructive updates to its environment. If false, the tool performs only
additive updates", so a write is not automatically destructive.  Of the 64
``.manage`` tools, 21 only add.  Marking those destructive would train operators
to click through confirmation prompts on routine create operations, weakening the
signal for the 43 tools that genuinely destroy or overwrite state.

The additive tools are therefore listed explicitly in
:data:`ADDITIVE_MANAGE_TOOLS` rather than matched by name prefix.  A prefix rule
would silently misclassify any future tool whose name does not fit the pattern;
an explicit set makes a missing classification a visible test failure instead.

Both fields are always set
--------------------------
``destructiveHint`` **defaults to true** when omitted, and the SDK notes it is
"meaningful only when ``readOnlyHint == false``".  Leaving it unset on a
read-only tool would let a client applying spec defaults treat every read as
destructive, so both fields are stated on every tool.
"""

from typing import Optional

from mcp.types import ToolAnnotations

# ---------------------------------------------------------------------------
# Additive (non-destructive) write tools
# ---------------------------------------------------------------------------

#: ``.manage``-scoped tools that only *add* state and never destroy or
#: overwrite it.  These get ``destructiveHint=False``.
#:
#: Deliberately **not** included, despite being additive in mechanics:
#:
#: * ``add_user_to_group`` — grants every application assignment and
#:   administrator role attached to the target group, and is the
#:   privilege-escalation step in the injection chain. Classified on
#    impact rather than mechanics.
#:
#: Note the ``replace_*`` and ``update_*`` families are absent: they overwrite
#: existing configuration, which is destructive even though no object is
#: removed.
ADDITIVE_MANAGE_TOOLS: frozenset = frozenset({
    # Resource creation
    "create_user",
    "create_group",
    "create_policy",
    "create_policy_rule",
    "create_application",
    "create_brand",
    "create_custom_domain",
    "create_email_domain",
    "create_device_assurance_policy",
    "create_email_customization",
    # Activation — enables a resource; the inverse (deactivate_*) is destructive
    "activate_application",
    "activate_policy",
    "activate_policy_rule",
    # Asset upload — adds a theme asset; delete_* counterparts are destructive
    "upload_brand_theme_logo",
    "upload_brand_theme_favicon",
    "upload_brand_theme_background_image",
    # Installs an OIN catalog app instance
    "install_oin_app",
    # Sends a test message; changes no org state
    "send_test_email",
    # Adds a certificate to a domain
    "upsert_custom_domain_certificate",
    # Trigger DNS verification; read-like, but requires a .manage scope
    "verify_custom_domain",
    "verify_email_domain",
})


# ---------------------------------------------------------------------------
# Tools with no TOOL_SCOPE_REGISTRY entry
# ---------------------------------------------------------------------------

#: Tools that are registered but absent from ``TOOL_SCOPE_REGISTRY``, so the
#: scope suffix cannot classify them.  Mapped here explicitly as
#: ``(readOnlyHint, destructiveHint)``.
#:
#: ``export_users_csv`` is listed because it has no registry entry at all — a
#: pre-existing gap (it is never pruned by scope and never appears in
#: ``get_scope_status``'s ``disabled_tools``), tracked separately.  It writes a
#: file to the local filesystem, so it is not read-only, but it destroys
#: nothing in the Okta org.
UNSCOPED_TOOL_HINTS: dict = {
    # Diagnostic; never pruned.  Reports which tools are disabled and why.
    "get_scope_status": (True, False),
    # Writes a CSV to disk — a local side effect, but additive.
    "export_users_csv": (False, False),
}

#: Fallback for a registered tool that matches nothing above — in practice the
#: dynamically registered scope-info stubs from ``utils/scope_stubs.py``, which
#: only return remediation text.  Read-only is both correct for those and the
#: safe default: it never understates a tool as additive when it destroys.
_DEFAULT_HINTS = (True, False)


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------

def annotations_for(tool_name: str, required_scope: Optional[str] = None) -> ToolAnnotations:
    """Return the :class:`ToolAnnotations` to publish for ``tool_name``.

    Args:
        tool_name: The MCP tool name, as registered with FastMCP.
        required_scope: The tool's entry from ``TOOL_SCOPE_REGISTRY``, or
            ``None`` when the tool has no registry entry.

    Returns:
        ``ToolAnnotations`` with both ``readOnlyHint`` and ``destructiveHint``
        set explicitly — never ``None``, since ``destructiveHint`` defaults to
        true when omitted.
    """
    if tool_name in UNSCOPED_TOOL_HINTS:
        read_only, destructive = UNSCOPED_TOOL_HINTS[tool_name]
    elif required_scope and required_scope.endswith(".read"):
        read_only, destructive = True, False
    elif required_scope and required_scope.endswith(".manage"):
        read_only = False
        destructive = tool_name not in ADDITIVE_MANAGE_TOOLS
    else:
        read_only, destructive = _DEFAULT_HINTS

    return ToolAnnotations(readOnlyHint=read_only, destructiveHint=destructive)


def is_destructive(tool_name: str, required_scope: Optional[str] = None) -> bool:
    """Return ``True`` if ``tool_name`` is published with ``destructiveHint``.

    Convenience for tests and documentation generation; the annotation itself
    always comes from :func:`annotations_for`.
    """
    return bool(annotations_for(tool_name, required_scope).destructiveHint)
