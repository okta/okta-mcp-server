# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for MCP Tool Annotations.

Annotations tell a client whether a tool reads or destroys, so it can apply its
own confirmation policy before dispatching a call. They are hints, not a gate —
the server-side gate is ``utils/elicitation.py``.

The two tests that matter most here are:

* ``test_read_tools_state_destructive_false_explicitly`` — ``destructiveHint``
  defaults to **true** when omitted, so a read tool that leaves it unset would be
  treated as destructive by any client applying spec defaults.
* ``TestCompleteness`` — every registered tool must carry annotations, so a tool
  added later cannot ship unannotated.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from mcp.types import ToolAnnotations

from okta_mcp_server.utils.annotations import (
    ADDITIVE_MANAGE_TOOLS,
    UNSCOPED_TOOL_HINTS,
    annotations_for,
    is_destructive,
)
from okta_mcp_server.utils.scope_guard import apply_tool_annotations
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

READ_TOOLS = sorted(t for t, s in TOOL_SCOPE_REGISTRY.items() if s.endswith(".read"))
MANAGE_TOOLS = sorted(t for t, s in TOOL_SCOPE_REGISTRY.items() if s.endswith(".manage"))
DESTRUCTIVE_TOOLS = sorted(t for t in MANAGE_TOOLS if t not in ADDITIVE_MANAGE_TOOLS)


def _fake_tool(name: str):
    """A stand-in for FastMCP's internal ``Tool`` — only ``name``/``annotations``."""
    return SimpleNamespace(name=name, annotations=None)


def _fake_server(*tool_names):
    """A stand-in for ``FastMCP`` exposing just ``_tool_manager.list_tools()``."""
    tools = [_fake_tool(n) for n in tool_names]
    return SimpleNamespace(_tool_manager=SimpleNamespace(list_tools=lambda: tools)), tools


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------

class TestReadTools:
    @pytest.mark.parametrize("tool", READ_TOOLS)
    def test_read_tools_are_read_only(self, tool):
        a = annotations_for(tool, TOOL_SCOPE_REGISTRY[tool])
        assert a.readOnlyHint is True
        assert a.destructiveHint is False

    @pytest.mark.parametrize("tool", READ_TOOLS)
    def test_read_tools_state_destructive_false_explicitly(self, tool):
        """``destructiveHint`` defaults to true when omitted — it must be set."""
        assert annotations_for(tool, TOOL_SCOPE_REGISTRY[tool]).destructiveHint is not None

    def test_there_are_read_tools_to_check(self):
        assert len(READ_TOOLS) == 47


class TestDestructiveTools:
    @pytest.mark.parametrize("tool", DESTRUCTIVE_TOOLS)
    def test_destructive_manage_tools(self, tool):
        a = annotations_for(tool, TOOL_SCOPE_REGISTRY[tool])
        assert a.readOnlyHint is False
        assert a.destructiveHint is True

    def test_delete_and_deactivate_families_are_destructive(self):
        for tool in MANAGE_TOOLS:
            if tool.startswith(("delete_", "deactivate_", "remove_")):
                assert is_destructive(tool, TOOL_SCOPE_REGISTRY[tool]), tool

    def test_overwriting_families_are_destructive(self):
        """``replace_*`` / ``update_*`` overwrite existing config — destructive
        even though nothing is removed."""
        for tool in MANAGE_TOOLS:
            if tool.startswith(("replace_", "update_")):
                assert is_destructive(tool, TOOL_SCOPE_REGISTRY[tool]), tool

    def test_add_user_to_group_is_destructive_on_impact(self):
        """Additive in mechanics, but it grants the target group's app
        assignments and admin roles."""
        assert is_destructive("add_user_to_group", "okta.groups.manage") is True


class TestAdditiveTools:
    @pytest.mark.parametrize("tool", sorted(ADDITIVE_MANAGE_TOOLS))
    def test_additive_manage_tools(self, tool):
        a = annotations_for(tool, TOOL_SCOPE_REGISTRY[tool])
        assert a.readOnlyHint is False
        assert a.destructiveHint is False

    def test_create_family_is_additive(self):
        for tool in MANAGE_TOOLS:
            if tool.startswith("create_"):
                assert not is_destructive(tool, TOOL_SCOPE_REGISTRY[tool]), tool

    def test_counts_match_the_agreed_split(self):
        # 62 manage, not 64: confirm_delete_group / confirm_delete_application
        # were removed.
        assert len(ADDITIVE_MANAGE_TOOLS) == 21
        assert len(DESTRUCTIVE_TOOLS) == 41
        assert len(MANAGE_TOOLS) == 62


class TestClassificationIntegrity:
    def test_additive_set_contains_only_real_manage_tools(self):
        """A typo in the set would silently publish a tool as destructive."""
        assert ADDITIVE_MANAGE_TOOLS <= set(MANAGE_TOOLS)

    def test_additive_set_contains_no_read_tool(self):
        assert not (ADDITIVE_MANAGE_TOOLS & set(READ_TOOLS))

    def test_every_registry_tool_is_classified(self):
        for tool, scope in TOOL_SCOPE_REGISTRY.items():
            a = annotations_for(tool, scope)
            assert a.readOnlyHint is not None, tool
            assert a.destructiveHint is not None, tool

    def test_read_only_and_destructive_are_never_both_true(self):
        """The SDK defines destructiveHint as meaningful only when
        readOnlyHint is false."""
        for tool, scope in TOOL_SCOPE_REGISTRY.items():
            a = annotations_for(tool, scope)
            assert not (a.readOnlyHint and a.destructiveHint), tool


class TestUnscopedTools:
    def test_get_scope_status_is_read_only(self):
        a = annotations_for("get_scope_status", None)
        assert a.readOnlyHint is True
        assert a.destructiveHint is False

    def test_export_users_csv_is_additive_not_read_only(self):
        """It has no registry entry but writes a CSV to the local filesystem."""
        a = annotations_for("export_users_csv", None)
        assert a.readOnlyHint is False
        assert a.destructiveHint is False

    def test_unknown_tool_defaults_to_read_only(self):
        """Covers the scope-info stubs, which only return remediation text."""
        a = annotations_for("scope_info_okta_users_read", None)
        assert a.readOnlyHint is True
        assert a.destructiveHint is False

    def test_unscoped_hints_are_well_formed(self):
        for name, hints in UNSCOPED_TOOL_HINTS.items():
            assert len(hints) == 2, name
            assert all(isinstance(h, bool) for h in hints), name

    def test_registry_scope_wins_over_unscoped_default(self):
        """A registry entry must classify the tool, not the fallback."""
        a = annotations_for("delete_group", "okta.groups.manage")
        assert a.destructiveHint is True


# ---------------------------------------------------------------------------
# apply_tool_annotations
# ---------------------------------------------------------------------------

class TestApplyToolAnnotations:
    def test_annotates_every_registered_tool(self):
        server, tools = _fake_server("list_users", "delete_group", "create_user")

        count = apply_tool_annotations(server)

        assert count == 3
        assert all(t.annotations is not None for t in tools)

    def test_applies_the_correct_hints(self):
        server, tools = _fake_server("list_users", "delete_group", "create_user")
        apply_tool_annotations(server)
        by_name = {t.name: t.annotations for t in tools}

        assert by_name["list_users"].readOnlyHint is True
        assert by_name["list_users"].destructiveHint is False
        assert by_name["delete_group"].destructiveHint is True
        assert by_name["create_user"].readOnlyHint is False
        assert by_name["create_user"].destructiveHint is False

    def test_annotates_tools_absent_from_the_registry(self):
        server, tools = _fake_server("get_scope_status", "export_users_csv")
        apply_tool_annotations(server)

        assert tools[0].annotations.readOnlyHint is True
        assert tools[1].annotations.readOnlyHint is False

    def test_is_idempotent(self):
        server, tools = _fake_server("delete_group")
        apply_tool_annotations(server)
        first = tools[0].annotations
        apply_tool_annotations(server)

        assert tools[0].annotations == first

    def test_overwrites_a_pre_existing_annotation(self):
        """The registry is authoritative, not whatever a decorator declared."""
        server, tools = _fake_server("delete_group")
        tools[0].annotations = ToolAnnotations(readOnlyHint=True, destructiveHint=False)

        apply_tool_annotations(server)

        assert tools[0].annotations.destructiveHint is True

    def test_enumeration_failure_does_not_raise(self):
        """Metadata must never prevent server startup."""
        def boom():
            raise RuntimeError("tool manager unavailable")

        server = SimpleNamespace(_tool_manager=SimpleNamespace(list_tools=boom))

        assert apply_tool_annotations(server) == 0

    def test_one_unannotatable_tool_does_not_stop_the_others(self):
        class Stubborn:
            name = "bad_tool"

            @property
            def annotations(self):
                return None

            @annotations.setter
            def annotations(self, value):
                raise RuntimeError("read-only attribute")

        good = _fake_tool("list_users")
        tools = [Stubborn(), good]
        server = SimpleNamespace(_tool_manager=SimpleNamespace(list_tools=lambda: tools))

        count = apply_tool_annotations(server)

        assert count == 1
        assert good.annotations.readOnlyHint is True


# ---------------------------------------------------------------------------
# Completeness — guards against a future tool shipping unannotated
# ---------------------------------------------------------------------------

class TestCompleteness:
    def test_every_live_tool_is_annotated(self):
        """Imports the real server and asserts every registered tool — including
        the dynamically registered scope stubs — carries annotations."""
        import asyncio

        from okta_mcp_server.server import mcp
        from okta_mcp_server.tools.applications import applications  # noqa: F401
        from okta_mcp_server.tools.customization.brands import brands  # noqa: F401
        from okta_mcp_server.tools.customization.custom_domains import custom_domains  # noqa: F401
        from okta_mcp_server.tools.customization.custom_pages import custom_pages  # noqa: F401
        from okta_mcp_server.tools.customization.custom_templates import custom_templates  # noqa: F401
        from okta_mcp_server.tools.customization.email_domains import email_domains  # noqa: F401
        from okta_mcp_server.tools.customization.themes import themes  # noqa: F401
        from okta_mcp_server.tools.device_assurance import device_assurance  # noqa: F401
        from okta_mcp_server.tools.groups import groups  # noqa: F401
        from okta_mcp_server.tools.policies import policies  # noqa: F401
        from okta_mcp_server.tools.system_logs import login_failures, system_logs  # noqa: F401
        from okta_mcp_server.tools.user_resources import user_resources  # noqa: F401
        from okta_mcp_server.tools.users import users  # noqa: F401

        apply_tool_annotations(mcp)
        tools = asyncio.run(mcp.list_tools())

        assert tools, "no tools registered"
        unannotated = [t.name for t in tools if t.annotations is None]
        assert not unannotated, f"tools missing annotations: {unannotated}"

        for t in tools:
            assert t.annotations.readOnlyHint is not None, t.name
            assert t.annotations.destructiveHint is not None, t.name
