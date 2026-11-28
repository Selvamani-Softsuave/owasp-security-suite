"""Tier 2 - Mass assignment / over-posting verification tests."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter
from config_models import TargetConfig
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier2,
    pytest.mark.owasp("A01:2025", "Broken Access Control (Mass Assignment)"),
]


def _find_persisted_restricted_fields(
    data: Any,
    restricted_fields: dict[str, Any],
) -> list[str]:
    """Check whether any restricted key in a JSON payload reflects the injected value."""
    leaked: list[str] = []
    if not isinstance(data, dict):
        return leaked
    for key, injected_val in restricted_fields.items():
        if key in data and data[key] == injected_val:
            leaked.append(f"{key}={injected_val!r}")
    return leaked


def test_mass_assignment_restricted_fields_ignored_or_rejected(
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Verify configured PUT/POST/PATCH endpoints ignore or reject restricted fields."""
    targets = target_config.security_checks.tier2.mass_assignment_endpoints
    if not targets:
        pytest.skip("No mass_assignment_endpoints configured under security_checks.tier2.")

    failures: list[str] = []
    for item in targets:
        creds = auth_adapter.authenticate(item.persona)
        url = build_url(target_config.base_urls.api, item.path)
        combined_payload = {**item.valid_payload, **item.restricted_fields}

        resp = http_client.request(
            item.method,
            url,
            headers=creds.headers,
            cookies=creds.cookies,
            json=combined_payload,
        )

        # Strict rejection is safe
        if resp.status_code in {400, 403, 422}:
            continue

        if resp.status_code >= 500:
            failures.append(
                f"{item.method} {item.path} returned HTTP {resp.status_code} on mass assignment probe."
            )
            continue

        try:
            resp_json = resp.json()
        except ValueError:
            resp_json = None

        persisted = _find_persisted_restricted_fields(resp_json, item.restricted_fields)

        if not persisted and item.verify_get_path:
            verify_url = build_url(target_config.base_urls.api, item.verify_get_path)
            get_resp = http_client.get(verify_url, headers=creds.headers, cookies=creds.cookies)
            try:
                get_json = get_resp.json()
            except ValueError:
                get_json = None
            persisted = _find_persisted_restricted_fields(get_json, item.restricted_fields)

        if persisted:
            failures.append(
                f"{item.method} {item.path} allowed mass assignment of restricted fields: {', '.join(persisted)}"
            )

    assert not failures, "Mass assignment vulnerability detected:\n" + "\n".join(failures)
