# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Refusal path for the customization delete tools.

These eleven tools always declined to act without confirmation, so they were not
part of the vulnerability. What changed is *what they say*: they previously
reported "cancelled" even when no human had been asked, which is misleading in an
incident review. They now return the explicit refusal payload.

Parametrised so the refusal branch of every one is exercised — an untested
fail-closed branch is the kind that quietly becomes fail-open.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from okta_mcp_server.tools.customization.custom_domains.custom_domains import delete_custom_domain
from okta_mcp_server.tools.customization.custom_pages.custom_pages import (
    delete_customized_error_page,
    delete_customized_sign_in_page,
    delete_preview_error_page,
    delete_preview_sign_in_page,
)
from okta_mcp_server.tools.customization.custom_templates.custom_templates import (
    delete_all_email_customizations,
    delete_email_customization,
)
from okta_mcp_server.tools.customization.email_domains.email_domains import delete_email_domain
from okta_mcp_server.tools.customization.themes.themes import (
    delete_brand_theme_background_image,
    delete_brand_theme_favicon,
    delete_brand_theme_logo,
)

BRAND_ID = "brd1234567890ABCDEF"
THEME_ID = "thd1234567890ABCDEF"

PAGES = "okta_mcp_server.tools.customization.custom_pages.custom_pages.get_okta_client"
THEMES = "okta_mcp_server.tools.customization.themes.themes.get_okta_client"
TEMPLATES = "okta_mcp_server.tools.customization.custom_templates.custom_templates.get_okta_client"
DOMAINS = "okta_mcp_server.tools.customization.custom_domains.custom_domains.get_okta_client"
EMAIL_DOMAINS = "okta_mcp_server.tools.customization.email_domains.email_domains.get_okta_client"

CASES = [
    ("delete_custom_domain", delete_custom_domain, {"domain_id": "OcD1234567890ABCDEF"}, DOMAINS),
    ("delete_customized_error_page", delete_customized_error_page, {"brand_id": BRAND_ID}, PAGES),
    ("delete_preview_error_page", delete_preview_error_page, {"brand_id": BRAND_ID}, PAGES),
    ("delete_customized_sign_in_page", delete_customized_sign_in_page, {"brand_id": BRAND_ID}, PAGES),
    ("delete_preview_sign_in_page", delete_preview_sign_in_page, {"brand_id": BRAND_ID}, PAGES),
    (
        "delete_email_customization",
        delete_email_customization,
        {"brand_id": BRAND_ID, "template_name": "UserActivation", "customization_id": "oel1234567890ABCDE"},
        TEMPLATES,
    ),
    (
        "delete_all_email_customizations",
        delete_all_email_customizations,
        {"brand_id": BRAND_ID, "template_name": "UserActivation"},
        TEMPLATES,
    ),
    ("delete_email_domain", delete_email_domain, {"email_domain_id": "OeD1234567890ABCDEF"}, EMAIL_DOMAINS),
    ("delete_brand_theme_logo", delete_brand_theme_logo, {"brand_id": BRAND_ID, "theme_id": THEME_ID}, THEMES),
    ("delete_brand_theme_favicon", delete_brand_theme_favicon, {"brand_id": BRAND_ID, "theme_id": THEME_ID}, THEMES),
    (
        "delete_brand_theme_background_image",
        delete_brand_theme_background_image,
        {"brand_id": BRAND_ID, "theme_id": THEME_ID},
        THEMES,
    ),
]

IDS = [c[0] for c in CASES]


@pytest.mark.parametrize("tool_name,tool,kwargs,client_target", CASES, ids=IDS)
class TestCustomizationDeletesRefuseWithoutConfirmation:
    @pytest.mark.asyncio
    async def test_refusal_payload_is_explicit(self, tool_name, tool, kwargs, client_target, ctx_no_elicitation):
        client = AsyncMock()
        with patch(client_target, return_value=client):
            result = await tool(ctx=ctx_no_elicitation, **kwargs)

        assert result["performed"] is False
        assert result["confirmation_unavailable"] is True
        assert result["tool"] == tool_name

    @pytest.mark.asyncio
    async def test_declining_still_reports_cancellation(
        self, tool_name, tool, kwargs, client_target, ctx_elicit_decline
    ):
        """A real decline is distinct from a refusal and keeps its own wording."""
        client = AsyncMock()
        with patch(client_target, return_value=client):
            result = await tool(ctx=ctx_elicit_decline, **kwargs)

        assert result.get("confirmation_unavailable") is None
        assert result["success"] is False
