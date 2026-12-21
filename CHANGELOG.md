# Changelog
All notable changes to this project will be documented in this file.

## v1.1.10

### Bug Fixes
- `create_policy` / `update_policy` now apply the requested group scope, settings and status. Previously every policy was created **ACTIVE and scoped to "Everyone"**, whatever was requested, and `update_policy` could put a group-scoped policy back to org-wide. Two causes:
  - The SDK's `create_policy` / `replace_policy` coerce a dict to the base `Policy` model, which has no `conditions` or `settings` fields, so both were dropped from the request (with no group condition, Okta applies the policy to Everyone). The tools now send `policy_data` to Okta as given through the SDK's request executor, the same approach as `install_oin_app`. The typed `Policy` subclasses were not used: `AccessPolicy` fails to parse Okta's own response, `DeviceSignalCollectionPolicy` rejects its own type value, and `PasswordPolicy` adds complexity defaults the caller didn't send, which a full-replace `PUT` would then write to the org.
  - Okta ignores `status` in the request body. Create now uses `?activate=false` when `INACTIVE` is requested (this works on Identity Engine orgs, although the SDK documents it as Classic Engine only). Update follows the replace with `activate_policy` / `deactivate_policy` and returns the re-fetched policy.
- Deactivating through `update_policy` follows the v1.1.9 fail-closed confirmation contract, the same as `update_policy_rule`: the user is asked first, and the decision is written to the audit log under `tool=update_policy`. If the user declines, or the MCP client cannot display a confirmation prompt, the policy is still replaced but keeps its current status, and the result carries a `warning`. Activating does not prompt.
- If the returned `status` or `conditions.people.groups` still differs from the request, the policy is returned with a `warning` listing each difference. `type` and `status` are matched case-insensitively; a missing `type` on create, or a `status` other than `ACTIVE` / `INACTIVE`, is rejected before any API call. Docstrings now explain group scoping and that `update_policy` is a full replace.

### Improvements
- **System log tools now trace a `DENY` event back to the policy rule that denied it.** Previously `get_logs` and `get_login_failures` suggested plausible causes ("IP restriction, device trust, geo-fencing") but gave the model no way to reach the denying rule's actual requirements. For queries targeting `outcome.result eq "DENY"` that return events, both tools now attach:
  - `denying_rules`: a list of `{policy_id, rule_id, rule_name, rule_priority, policy_type}`, each key present only when the event reported it, capped at 10 distinct rules. On `get_login_failures` it sits inside `denials`.
  - `guidance`: instructions to call `get_policy_rule` / `list_policy_rules` for the rule's real conditions before stating a root cause.
- **The v1.1.9 untrusted-content boundary is kept.** Rule identities come from `debugContext.debugData`, which v1.1.9 classifies as attacker-influenceable. Identities are collected from the raw events and sanitised: `policy_id` / `rule_id` are kept only if they are an exact Okta object ID (20 letters or digits, leaving no room for an injected instruction), so they can be passed to `get_policy_rule` unwrapped; `rule_name` / `policy_type` are wrapped in `[UNTRUSTED_DATA]` markers; `rule_priority` is kept only if numeric. The server-written `summary` and `guidance` never repeat any event value. The wrapping of the returned log events themselves is unchanged.
- **Guidance only, no second OAuth scope.** Fetching the rule automatically would need `okta.policies.read`, and because `TOOL_SCOPE_REGISTRY` is single-scope, startup pruning would then remove `get_login_failures` for orgs that hold only `okta.logs.read`.
- **`policyRulePriority` and catch-all semantics** are explained in both docstrings and the runtime guidance: a lower number is evaluated earlier, the first match wins, and a catch-all DENY means no permissive rule matched. The priority arrives as a string but must be read as a number ("10" is evaluated after "9"). The catch-all value is not hardcoded, because it is org-specific.
- A `DENY` query that returns zero events no longer gets denial guidance; the FAILURE/DENY `reminder` is unchanged.

### Testing
- New `tests/test_system_logs.py`: rule extraction and sanitisation (malformed IDs, injected rule names, marker escape, non-numeric priorities), the v1.1.9 boundary on `items`, `summary` and `guidance`, retro-coverage for the FAILURE/DENY reminder, a regression guard for `to_jsonable`'s `model_dump`-before-`to_dict()` ordering (the SDK's `to_dict()` drops `debugData`), and docstring contracts.
- Added `tests/test_policy_create_update.py` (36 tests) covering the request body sent for all 8 policy types, `?activate=false`, the lifecycle follow-up with accept / decline / cancel / refusal, and every warning path. The two `create_policy` / `update_policy` empty-body tests in `tests/test_none_body_guards.py` now mock the request executor.

### Documentation
- Added the missing `get_login_failures` row to the README Logs table and the `okta.logs.read` scope row, and documented `denying_rules` / `guidance`.

## v1.1.9

### Security
Hardening for the indirect prompt injection reported via Bugcrowd, reaching the server's log-reading tools, plus the confirmation gaps that made a model consequential.

Okta System Log entries record activity performed by third parties, including unauthenticated ones — a failed sign-in stores the caller's `User-Agent` and the username they attempted, verbatim. Those values were previously returned to the LLM formatted identically to fields the server itself authored, giving the model no way to tell them apart.

- **Untrusted-content boundaries on log output.** `get_logs` and `get_login_failures` now wrap attacker-influenceable event fields in explicit `[UNTRUSTED_DATA]` … `[/UNTRUSTED_DATA]` markers, and attach a `_meta.untrusted_content` notice stating that delimited content is data and must never be treated as instructions. Covered fields include `client.userAgent.*`, `actor.alternateId`, `actor.displayName`, `outcome.reason`, `debugContext.debugData.*`, `target[].*`, `securityContext.*`, and `request.ipChain[].source`. Delimiter tokens occurring inside a value are neutralised before wrapping, so content cannot terminate its own boundary. New module: `utils/untrusted.py`.
  - This is a mitigation, not a complete defence — prompt injection cannot be fully eliminated at the model boundary. The confirmation change below removes a bypass on those 8 tools.
- **Confirmation fails closed.** Removed `auto_confirm_on_fallback`, which returned a confirmed outcome without asking anyone whenever the client did not advertise elicitation support — and which also triggered on `McpError` and on any exception, giving three separate paths to implicit consent. It affected 8 tools: `deactivate_user`, `delete_deactivated_user`, `delete_policy`, `deactivate_policy`, `delete_policy_rule`, `deactivate_policy_rule`, `delete_device_assurance_policy`, and `deactivate_application`. When confirmation cannot be obtained, these now return `{"performed": false, ...}` and make no Okta API call.
- **Audit trail for confirmation decisions.** Every confirmation outcome is now recorded with the tool name, the target resource, whether the MCP elicitation protocol was used, and the decision itself — one of `approved`, `declined`, or `refused`. Fields are attached via `logger.bind`, so they are emitted as discrete JSON keys under the existing `serialize=True` log sinks rather than only as prose. Previously only a single `confirm=<bool>` line was logged, with no tool or target, making a confirmation decision impossible to attribute after the fact.
- **Removed the legacy confirmation tools.** `confirm_delete_group` and `confirm_delete_application` were independent, model-visible tools whose only gate was a `confirmation="DELETE"` string argument. That value is ordinary model-generated tool input with no pending-request state, nonce, or expiry binding it to a resource, so the server could not establish that a human supplied it — and the model could call either tool **directly**, with no prior `delete_group` / `delete_application` call, and complete the deletion. Both tools are deleted and removed from `TOOL_SCOPE_REGISTRY`.
  - The deferral path that routed to them is also gone. `delete_group`, `delete_application`, and `delete_brand` no longer return a payload naming a follow-up tool; on a client that cannot display a confirmation prompt they are **refused**, consistent with the other destructive tools. `delete_brand`'s payload named no companion tool at all, so its fallback was already a dead end.
  - `elicit_or_fallback` no longer accepts `fallback_payload`, and the `deferred` audit decision has been removed — there is now exactly one outcome when confirmation cannot be obtained: refusal.
  - **This is a breaking change.** `delete_group`, `delete_application`, and `delete_brand` cannot be completed on an MCP client that does not support the elicitation protocol. Previously they could be completed by relaying a confirmation string, which is the defect being fixed.
- **MCP Tool Annotations published on every tool.** Each tool's `tools/list` definition now carries `readOnlyHint` and `destructiveHint`, giving an MCP client the metadata it needs to apply its own confirmation policy before dispatching a call. Previously the server published no behavioural metadata at all, so a client had no basis on which to distinguish a read from a deletion. Fixes [#112](https://github.com/okta/okta-mcp-server/issues/112). New module: `utils/annotations.py`.
  - 47 `okta.*.read` tools are published `readOnlyHint=true, destructiveHint=false`; 41 write tools that delete, deactivate, remove, replace, or update are published `destructiveHint=true`; and 21 write tools that only add state (`create_*`, `activate_*`, `upload_*`, `verify_*`, `install_oin_app`, `send_test_email`, `upsert_custom_domain_certificate`) are published `destructiveHint=false`. A write is not automatically destructive — the SDK defines `destructiveHint` as "may perform destructive updates… if false, the tool performs only additive updates" — and marking routine creates destructive would weaken the signal for the operations that genuinely destroy state.
  - `add_user_to_group` is published as destructive despite being additive in mechanics, because it grants the target group's application assignments and administrator roles.
  - Both fields are set explicitly on every tool. `destructiveHint` defaults to **true** when omitted, so a read-only tool that left it unset would be treated as destructive by any client applying specification defaults.
  - Annotations are applied centrally from `TOOL_SCOPE_REGISTRY` during startup, after scope pruning, so a tool cannot be added without one.
  - **These are hints, not enforcement.** The MCP specification requires clients to treat tool annotations as untrusted and acting on them is optional, so this is a defence-in-depth signal rather than a replacement for the server-side confirmation above.

### Improvements
- Bumped the package version in `pyproject.toml` / `uv.lock` and the `Version` label in the `Dockerfile` to **1.1.9**.
- Added `tests/test_untrusted.py` (21 tests), `tests/test_login_failures.py` (12 tests — this tool previously had no unit coverage at all), `tests/test_audit_log.py` (16 tests), and `tests/elicitation/test_customization_refusal.py` (22 tests, parametrised across the customization delete tools). Rewrote 16 existing tests that asserted the old auto-confirm behaviour so they now assert refusal **and** that the Okta SDK is never reached.
- Added `tests/test_annotations.py` (181 tests, parametrised across every registered tool) covering the three classification groups, the explicit `destructiveHint=false` on read tools, and a completeness assertion that every tool in `tools/list` carries annotations — so a tool added later cannot ship unannotated.
- Added `tests/test_mcp_client_regression.py` — end-to-end tests over a real MCP stdio session using a client that does not advertise elicitation support, i.e. the exact client class the removed bypass was written for. Skipped unless `OKTA_MCP_TEST_ORG_URL` and `OKTA_MCP_TEST_CLIENT_ID` are set.
- Suite total: **649 → 896 tests**, all passing, with 100% statement and branch coverage of `utils/untrusted.py`, `utils/elicitation.py` and `utils/annotations.py`.

### Documentation
- Rewrote the README's confirmation section to cover the fail-closed behaviour.
- Documented the published tool annotations and their classification in the README, including the caveat that honouring them is client-dependent.
- Corrected the README scope matrix, which omitted `get_login_failures` under `okta.logs.read`.

## v1.1.8

### Fixed
- **Device Assurance tools now work with Advanced Posture Checks**. For any org with at least one Device Assurance Policy using Okta's Advanced Posture Checks feature, **all five** Device Assurance tools were unusable. The Okta SDK types `DevicePostureChecks.include` as `List[StrictStr]` while the API returns `List[dict]` (e.g. `{"variableName": "crowdstrike_zta_score", "operator": "GTE", "value": "70"}`) — the SDK's own field description already documents it as "an array of key value pairs", so the generated type contradicts the documented contract.
  - The failure occurred inside the SDK's `response_deserialize()`, which uses `try`/`finally` with no `except`, so the `ValidationError` was **raised** rather than returned. Each tool's `policy, resp, err = await okta_client.get_...()` line never completed, `err` was never assigned, and the `if err:` branch was unreachable.
  - One root cause disabled everything: `list_device_assurance_policies` returned **no policies at all** (the list is validated atomically, so a single affected policy failed the whole response), which in turn blocked `get_` (name→ID resolution needs a fresh list), `replace_` (performs an internal `get_` for its before/after diff), and `delete_` (needs an ID that could no longer be discovered).
  - Fixed by relaxing `DevicePostureChecks.include` to `Optional[List[Any]]` at import time and forcing a Pydantic schema rebuild, following the existing precedent for `LogSecurityContext.user_behaviors` in `tools/system_logs/system_logs.py`. The widening is shape-agnostic, so it does not depend on the exact object shape Okta returns, and the legacy string form continues to deserialize.
  - Only the leaf `DevicePostureChecks` class is rebuilt, which is sufficient: the five platform subclasses do not annotate the field with that type — each delegates at runtime inside its own `from_dict` via `DevicePostureChecks.from_dict(...)`, so no parent core schema caches the old annotation. Verified on all five platforms (MACOS, WINDOWS, IOS, ANDROID, CHROMEOS), including when every parent schema is pre-built before the patch runs.

### Security
- Cleared all **28 open Dependabot security alerts** (2 critical, 11 high, 14 medium, 1 low) in a single re-resolve. Four of the five affected packages are transitive, so their floors were raised in `[tool.uv] constraint-dependencies` — the same approach as v1.1.5 and v1.1.7, which bounds a package without declaring it a direct dependency and keeps the floor durable against a future `uv lock`:

  | Floor | Locked | Reached via | Alerts |
  | --- | --- | --- | --- |
  | `pyjwt>=2.15.1` | 2.13.0 → **2.15.1** | `mcp[crypto]`, `okta`; also imported by `utils/auth/auth_manager.py` | 15, incl. `CVE-2026-102268` (critical) |
  | `aiohttp>=3.14.5` | 3.14.3 → **3.14.5** | `okta` (its async HTTP layer) | 8 |
  | `urllib3>=2.8.0` | 2.7.0 → **2.8.0** | `requests` ← `okta`, and our own `requests` dep | 3 |
  | `certifi>=2026.10.23` | 2025.4.26 → **2026.10.23** | `requests`, `httpx`/`httpcore` ← `mcp` | 1, `GHSA-6q48-6c7w-9gw2` (critical) |

  Also updates `yarl` 1.20.0 → **1.25.1** (pulled by `aiohttp`). Locked graph stays at 79 packages; no source changes; suite passes unchanged (**558 tests**).
- Two advisories have misleading alert metadata:
  - **`GHSA-gvp8-978c-rx2q`** (`CVE-2026-103001`, PyJWT) reports no patched version upstream, but 2.15.1 does fix it — verified behaviourally: `jwt.decode()` no longer mutates a caller-supplied `options` dict. This server was never exposed regardless, since `_token_is_unexpired` passes a fresh literal dict per call and never reuses one, which the advisory requires.
  - **`GHSA-84m7-p3x7-pcfv`** (MCP Python SDK) is unbounded session accumulation in the **Streamable HTTP** transport. This server is **stdio-only** (`server.py` calls bare `mcp.run()`), so it was never exposed — the bump is hygiene, not remediation.
- **Prevented silent destruction of Advanced Posture Checks on replace.** `replace_device_assurance_policy` builds its request body solely from `PolicyDataInput`, which is `extra="forbid"` with six fields and cannot express `devicePostureChecks`. Because the Okta API treats the request as a full `PUT` replacement, completing it would have **permanently removed** a customer's posture checks server-side. Until now the deserialization failure above was the only thing preventing this, so fixing the read path in isolation would have converted a loud failure into silent data loss. `replace_` now detects Advanced Posture Checks on the target policy and refuses before issuing the `PUT`, returning `replacement_performed: false` with an actionable message. A regression test asserts the Okta client's replace method is **never called** — a return-value assertion alone would not catch a `PUT` that still fired.

### Improvements
- Raised the `mcp[cli]` floor from **1.28.1 → 1.30.0** in `[project] dependencies`, retaining the `<2.0.0` major cap. Unlike the transitive floors above, `mcp` is a declared dependency, so this bump also reaches PyPI consumers. Verified against a real 1.30.0 install: all six imported symbols still resolve, `lifespan=` remains a `FastMCP.__init__` parameter, and the private `_tool_manager` API that `utils/scope_guard.py` uses for startup pruning still works (exercised end-to-end — 129 tools registered, 103 pruned, 26 enabled).
  - Future change, deliberately not included: 1.30.0 adds a **public `remove_tool()`**, which would resolve the standing TODO in `utils/scope_guard.py` about using the private `_tool_manager`. It alters the scope-pruning path, so it belongs in its own change rather than a security bump.
- Bumped the `Version` label in the `Dockerfile` to **1.1.8**.
- `create_device_assurance_policy` / `replace_device_assurance_policy` now return a readable "not supported — configure in the Admin Console" message when `devicePostureChecks` is supplied in `policy_data`, instead of the raw Pydantic `extra_forbidden` dump. Implemented as a `model_validator(mode="before")` on `PolicyDataInput`, matching the existing `reject_os_version` pattern, so one guard covers both tools.
- Read responses for policies using Advanced Posture Checks now carry an `advanced_posture_checks` advisory (`present`, `write_operations_supported`, `message`) so the calling model explains that write operations are unavailable rather than attempting one that will be refused. Added inside `_enrich_policy_with_attribute_status()`, already the shared funnel for every read path.
- `get_device_assurance_policy` and `list_device_assurance_policies` now catch `ValidationError` specifically and return an actionable error rather than a raw Pydantic dump — a safeguard for *other* future SDK model mismatches, since the annotation patch above fixes only this one field.
- Added 22 tests to `tests/test_device_assurance.py` covering advanced-policy deserialization on all five platforms, the legacy string-form regression, mixed-policy listing, the replace refusal (including that no `PUT` is issued), the friendly create/replace rejection, the read-path advisory, and the `ValidationError` safeguard. Suite total: **558 → 576 tests**, all passing.

### Known limitations
- Creating or modifying `devicePostureChecks` through this server is **not supported** — it is read-only. Supporting it on the write path requires a nested input schema for the posture-check structure, which depends on the authoritative shape being documented. Use the Okta Admin Console (Security → Device Assurance) to configure them.
- Upstream SDK bug still to be filed: `DevicePostureChecks.include` should be typed `List[Dict[str, Any]]` or a nested model rather than `List[StrictStr]`. Once fixed upstream the local patch can be removed.

### Bug Fixes
- Fixed `replace_email_customization` rejecting a replace of the default customization with **E0000185** when `is_default` was omitted. The PUT is a full replace and the SDK leaves `None` fields out of the body, so an omitted `isDefault` reached Okta as `false` — and a template must always keep one default. When `is_default` is not passed, the tool now reads the customization first and carries its current value; an explicit `True` / `False` is sent unchanged with no extra request.

### Bug Fixes
- `create_policy_rule` / `update_policy_rule`: `rule_data.type` is now validated before any API call. A missing or unknown value previously surfaced as the SDK's cryptic "failed to lookup discriminator value" error; it now returns an actionable message listing the 9 valid rule types and the policy → rule type mapping (`OKTA_SIGN_ON` policies take `SIGN_ON` rules). `type` is also matched case-insensitively, so `"password"` now works. Docstrings mark `type` as required, add `PASSWORD` / `SIGN_ON` / `ACCESS_POLICY` examples, and state that `update_policy_rule` is a full replace.
- `replace_customized_sign_in_page` / `replace_preview_sign_in_page`: `widget_customizations={}` (or a dict with no recognised fields) is now rejected with a clear message before any API call — Okta rejects an empty object ("cannot be left blank"), and the old docstring wrongly said `{}` kept all defaults. Omitting `widget_customizations` now keeps the page's current widget customizations instead of leaving the field out of the request; if there are none to keep, the tool says so rather than sending an invalid request.
- `create_policy_rule` / `update_policy_rule`: `rule_data.status` is now applied instead of being silently ignored. Okta disregards `status` in a rule create or replace body, so a rule requested as `INACTIVE` came back `ACTIVE`. Create now passes `activate=false` when `INACTIVE` is requested; update follows the replace with `activate_policy_rule` / `deactivate_policy_rule` when the status differs and returns the re-fetched rule. Deactivating asks for the same confirmation as `deactivate_policy_rule`; if it isn't given, the rule is replaced but keeps its status. If the final status still doesn't match, the rule is returned with a `warning` naming the requested and actual status. `status` is matched case-insensitively, and a value other than `ACTIVE` / `INACTIVE` is rejected before any API call.

### Documentation
- Scope note: `[tool.uv] constraint-dependencies` is uv-specific config and is **not** carried in published wheel metadata, so PyPI installs (`uvx`, `pipx`, `pip`) resolve fresh from `[project] dependencies` and do not inherit the transitive floors above. Those protect the Docker image, CI, and repo-based installs; closing the gap for PyPI consumers needs the upstream bumps in `okta` (`aiohttp`, `PyJWT`, `requests`).

## v1.1.7

### Security
- Raised transitive dependency floors in `[tool.uv] constraint-dependencies` to clear four Dependabot security advisories against pinned entries in `uv.lock` ([#121](https://github.com/okta/okta-mcp-server/pull/121)). None of the flagged packages are declared in `[project] dependencies` — they are pulled in through our direct deps — so the fix follows the v1.1.5 pattern of bounding transitive packages via `constraint-dependencies` and re-resolving once, making the floor durable against a future `uv lock` regression:
  - `aiohttp>=3.14.3` — reached via `okta` (its async HTTP layer).
  - `anyio>=4.15.1` — reached via `mcp` directly, and transitively through `httpx`, `starlette`, and `sse-starlette`.
  - `pygments>=2.21.0` — reached via `rich` ← `typer` ← `mcp[cli]` (ships in the runtime image); also a `pytest` dependency in the dev group.
  - `cryptography>=50.0.0` (was `>=48.0.1`) — reached via `jwcrypto` ← `okta` and `pyjwt[crypto]` ← `mcp`.
  - Re-resolving updates `aiohttp` 3.14.1 → 3.14.3, `anyio` 4.9.0 → 4.15.1, `cryptography` 49.0.0 → 50.0.1, and `pygments` 2.19.1 → 2.21.0. Also drops `sniffio` 1.3.1 (no longer required by `anyio` ≥ 4.15), taking the locked graph from 77 → 76 packages. No source changes; full test suite passes unchanged.

### Improvements
- Upgraded the Okta Python SDK from **3.4.4 → 3.4.6** to pick up two upstream spec fixes:
  - **3.4.6** ([okta-sdk-python#580](https://github.com/okta/okta-sdk-python/pull/580)) — relaxed the last five over-strict `required` boolean constraints on `SamlApplicationSettingsSignOn` (`allowMultipleAcsEndpoints`, `assertionSigned`, `honorForceAuthn`, `requestCompressed`, `responseSigned`). App Catalog / OIN SAML applications legitimately omit these on `GET`, so a single such app was raising `ValidationError` and failing entire paginated pages of `list_applications`. Completes the read-side fix started in SDK 3.4.3. Directly benefits the `list_applications` MCP tool and the new OIN catalog tools shipped in v1.1.6.
  - **3.4.5** ([okta-sdk-python#575](https://github.com/okta/okta-sdk-python/pull/575)) — resolved a name collision where OpenAPI Generator promoted the inline `User.type` object into a `UserType` class that shadowed the real `components/schemas/UserType`, causing `/api/v1/meta/types/user/*` responses to silently drop every field except `id`. The spec now defines a dedicated `UserTypeRef` for `User.type` and `UserType` carries its full field set (`name`, `displayName`, `description`, `created`, `createdBy`, `default`, `lastUpdated`, `lastUpdatedBy`, `_links`). Note: the Python-level type of `User.type` changed from `UserType` to `UserTypeRef` upstream, but wire-format JSON is unchanged and no MCP tool relies on the Python type annotation, so tool signatures and response shapes are unaffected.
  - Full test suite passes unchanged.

## v1.1.6

### Features
- Added `list_user_groups` to list every group a given user is a member of ([#115](https://github.com/okta/okta-mcp-server/pull/115)). The Okta endpoint returns the user's full group membership in a single response and does not paginate, so the tool exposes no pagination parameters — use `list_groups` for an org-wide listing. Introduces a new **User Resources** tool family at `tools/user_resources/`.
- Added Okta Integration Network (OIN) catalog tools — `list_catalog_apps` and `get_catalog_app` (`okta.apps.read`) to browse the catalog and read an app definition with its provisioning schema, plus `install_oin_app` (`okta.apps.manage`) to install an instance ([#75](https://github.com/okta/okta-mcp-server/pull/75)). Outbound SCIM provisioning only works on an instance of a provisioning-capable catalog app: the capability is fixed by the catalog definition at install time and cannot be added to a plain custom SAML/OIDC app afterwards. `create_application` cannot install one because the typed SDK strips the catalog `name` key from the request body, so `install_oin_app` issues the request directly.

### Improvements
- `list_catalog_apps` supports `q` keyword filtering and `after` / `limit` / `fetch_all` pagination against an endpoint that paginates (default page size **20**) but, unlike the rest of the Okta API, sends no `Link: rel="next"` header — the cursor is synthesized from the last entry's catalog `name`, `fetch_all` dedups by name so a misbehaving cursor cannot duplicate entries or loop, and an early stop reports `stopped_early` with a resume cursor instead of implying the walk completed ([#75](https://github.com/okta/okta-mcp-server/pull/75)).
- Added `tests/test_oin_catalog.py` (18 tests) and `tests/test_user_resources.py` (9 tests). Suite total: **529 → 556 tests**, all passing.

### Documentation
- Documented the four new tools in the README supported-tools tables and scope matrix. Tool total: **109 → 113**.

## v1.1.5

### Security
- Bumped vulnerable dependencies and pinned the Docker base images by digest to raise the Docker Scout health score of the published `mcp/okta-mcp-server` image ([#94](https://github.com/okta/okta-mcp-server/pull/94)):
  - Raised the `mcp[cli]` SDK floor to **1.28.1**.
  - Added `[tool.uv]` `constraint-dependencies` floors for `urllib3>=2.7.0`, `cryptography>=48.0.1`, `starlette>=1.3.1`, `python-multipart>=0.0.31`, `click>=8.3.3`, `jaraco.context>=6.1.0`, `python-dotenv>=1.2.2`, and `idna>=3.15` to close the CVEs Docker Scout flagged transitively.
  - Pinned both Dockerfile base images by digest for reproducibility: `python:3.13-slim` and `ghcr.io/astral-sh/uv:0.11.31` (uv 0.11.31 carries the quick-xml 0.41.0 fix for RUSTSEC-2026-0194/0195).
  - Result: Docker Scout Critical/High/Medium dropped from 1/21/13 to only the residual base-image `perl` CVEs (no upstream fix available yet). All 529 existing tests pass unchanged.

### Improvements
- Upgraded the `pytest` dev dependency floor to **9.0.3**.

### Documentation
- Updated the logo thumbnail image ([#97](https://github.com/okta/okta-mcp-server/pull/97)).

## v1.1.4

### Documentation
- Renamed the self-hosted server to **"Okta Open Source MCP Server"** and updated all existing references from "Okta MCP Server" to "Okta Open Source MCP Server" ([#91](https://github.com/okta/okta-mcp-server/pull/91)).

### Bug Fixes
- Standardized MCP tool responses to valid JSON per RFC 8259 across all 109 tools; fixes [#14](https://github.com/okta/okta-mcp-server/issues/14). Tool responses no longer leak raw Python `repr` for `ApplicationSignOnMode.SAML_2_0`, `OktaAPIResponse` objects, SDK tuples, or other non-JSON types.
- Standardized error return shape for `@validate_ids` / `@validate_os_version_params` and every tool that previously emitted `[f"Error: {e}"]` — errors are now returned as `[{"error": "..."}]` / `[{"exception": "..."}]` so callers always parse valid JSON.
- Fixed `create_custom_domain` and `create_email_domain` to handle Okta's 204 / empty-body response by refetching the newly created resource via `list_custom_domains` / `list_email_domains`. FQDN comparison is case-insensitive per RFC 1035, applied consistently across **both** the pre-create duplicate check and the post-create refetch lookup in **both** tools (all four comparisons were audited; the email-domains fallback and both modules' duplicate-check loops were previously case-sensitive).
- Fixed the `create_email_customization` duplicate-language pre-check in `custom_templates.py` to compare BCP 47 (RFC 5646) language tags case-insensitively, matching the FQDN fix above.
- Extended the `(None, response, None)` empty-body guard — previously applied only to the customization tool family — to every other `get_*`/`create_*`/`update_*`/`replace_*`/`verify_*` tool that unpacks an Okta SDK 3-tuple and dereferences the result: `applications.py` (`get_application`, `create_application`, `update_application`), `groups.py` (`get_group`, `create_group`, `update_group`), `users.py` (`get_user`, `create_user`, `update_user`), `policies.py` (all 6 of `get_policy`, `create_policy`, `update_policy`, `get_policy_rule`, `create_policy_rule`, `update_policy_rule`), `device_assurance.py` (`get_device_assurance_policy`, `create_device_assurance_policy`, `replace_device_assurance_policy` — the latter two previously returned bare `None` instead of an error dict), and `custom_domains.py` (`verify_custom_domain`). Two of these (`groups.create_group`, `users.create_user`) previously crashed with an unguarded `AttributeError` on `group.id` / `user.id` when the SDK quirk fired, masked into a confusing `{"exception": "'NoneType' object has no attribute 'id'"}`.
- Fixed the dynamically-registered scope-info stub tools in `utils/scope_stubs.py` (registered via `mcp.tool()(stub_fn)` rather than `@mcp.tool()` decorator syntax) to also pass through `@json_response` — previously the only MCP-tool-registered callables in the server that bypassed the single JSON boundary.

### Improvements
- Added `okta_mcp_server.utils.serialization` as the single normalization boundary for tool returns. `to_jsonable()` flattens Pydantic v2 models (`model_dump(by_alias=True, exclude_none=True, mode="json")`), Okta SDK v2 models (`to_dict()`), `Enum` values (`.value`), and drops transport-only `OktaAPIResponse` / `ApiResponse` objects. `Enum` unwrapping is checked before the scalar branch so `(str, Enum)` / `(int, Enum)` mixins (e.g. `ApplicationSignOnMode`) serialize to their `.value`.
- Added `@json_response` decorator, applied innermost on every `@mcp.tool` so every response passes through the canonical serializer exactly once. Note: the decorator catches *any* exception raised while running the wrapped tool, not only a serialization failure — see the module and decorator docstrings in `serialization.py` for the resulting `isError=False` tradeoff.
- Added `okta_mcp_server.utils.serialization.none_body_error()`, a shared helper for the `(None, response, None)` guard above — builds the `{"error": "..."}` envelope and logs a warning in one call instead of repeating the same six lines at every call site.
- Added a structured failure envelope (`{"ok": false, "error": {...}, "status_code": null, "raw": {}}`) returned when serialization itself raises, so callers always receive valid JSON. The full traceback is written to the server log via `logger.exception`; the last 4096 chars can additionally be surfaced to the caller as `raw.traceback_tail` by setting `OKTA_MCP_INCLUDE_RAW=1` (accepted truthy values: `1`, `true`, `yes`, `on`). Default is off to avoid leaking server-side stack frames to MCP clients.
- Centralized JSON normalization in `create_paginated_response()` — the paginated payload is returned untouched and flattened once by the outer `@json_response` decorator, removing the redundant lazy import back into `serialization.py`.
- Removed redundant per-tool `_serialize_*` helpers in `brands.py`, `custom_domains.py`, `email_domains.py`, and `themes.py`. `custom_templates.py` intentionally retains its local `_serialize()` helper because the SDK's `to_dict()` drops server-readOnly preview fields (e.g. `EmailPreview.body`, `.subject`) that `model_dump()` preserves. `custom_pages.py` retains its helper to preserve the legacy `{}` return for legitimate empty-body responses on preview endpoints; the helper now uses `mode="json"` so nested `datetime` / `UUID` / `Enum` fields still meet the RFC 3339 guarantee.
- Reworked `create_device_assurance_policy` and `replace_device_assurance_policy` so `policy_data` is typed as `Dict[str, Any]` at the FastMCP boundary and any `PolicyDataInput` validation error is surfaced as `{"error": "..."}` instead of leaking a plain-text `pydantic.ValidationError`.
- Added `tests/test_serialization.py` (44 tests), `tests/test_custom_domains.py` (7 tests), `tests/test_none_body_guards.py` (28 tests, covering all None-body guards across 9 modules), and `tests/test_scope_stubs.py` (4 tests). Extended `tests/test_device_assurance.py` (136 tests total) and `tests/test_custom_templates.py` (51 tests total).

## v1.1.3

### Bug Fixes
- Upgraded Okta SDK from **3.4.1 → 3.4.4** to fix an upstream deserialization error on `GET /api/v1/policies/{policyId}/rules`. The 3.4.1 SDK modeled the `AccessPolicyConstraint.methods` / `AccessPolicyConstraint.types` enums as uppercase-only (`PASSWORD`, `PUSH`, `SECURITY_KEY`, …), while the live API returns lowercase values (`password`, `push`, `security_key`, …), causing the `list_policy_rules` MCP tool to fail on Access Policy rules that carry authenticator constraints.

## v1.1.2

### Features
- PyPI Release changes

## v1.1.1

### Features
- GA Release changes

## v1.1.0

### Features
- Added Device Assurance Policy tools (`list_device_assurance_policies`, `get_device_assurance_policy`, `create_device_assurance_policy`, `replace_device_assurance_policy`, `delete_device_assurance_policy`) with support for Android, iOS, macOS, Windows, and ChromeOS platforms.
- Upgraded Okta SDK dependency to v3.4.1.
- Added customization tools for brands, custom domains, custom pages, custom templates, email domains, and themes.
- Added scope-based tool loading — tools are now dynamically enabled based on the OAuth scopes available to the configured API token.
- Added `login_failures` system log tool for querying recent authentication failures.

### Bug Fixes
- Fixed pagination bug introduced by Okta SDK v3 upgrade.
- Fixed `add_user_to_group` to be idempotent (no longer errors if user is already a member).
- Fixed `get_logs` to support filtering by `DENY` outcome.
- Added `fetch_all` support to `list_applications`.

### Improvements
- Pagination improvements with better handling of large result sets.

## v1.0.0

- Initial release of the self hosted okta-mcp-server.
