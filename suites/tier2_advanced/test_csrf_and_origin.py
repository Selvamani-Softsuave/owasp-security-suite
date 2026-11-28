"""Tier 2 - CSRF and Origin validation verification tests."""

from __future__ import annotations

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter
from config_models import TargetConfig
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier2,
    pytest.mark.owasp("A01:2025", "Broken Access Control (CSRF & Origin Validation)"),
]


def test_state_changing_endpoints_reject_mismatched_origin_and_missing_csrf(
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Verify state-changing endpoints reject mismatched Origin headers or missing anti-CSRF headers."""
    targets = target_config.security_checks.tier2.csrf_endpoints
    if not targets:
        pytest.skip("No csrf_endpoints configured under security_checks.tier2.")

    failures: list[str] = []
    for item in targets:
        creds = auth_adapter.authenticate(item.persona)
        url = build_url(target_config.base_urls.api, item.path)

        headers = {
            **creds.headers,
            "Origin": item.evil_origin,
            "Referer": f"{item.evil_origin}/attack.html",
        }
        if item.anti_csrf_header:
            headers.pop(item.anti_csrf_header, None)

        resp = http_client.request(
            item.method,
            url,
            headers=headers,
            cookies=creds.cookies,
            json=item.payload or {},
        )

        if resp.status_code not in {400, 403}:
            failures.append(
                f"{item.method} {item.path} accepted mismatched Origin '{item.evil_origin}' "
                f"(HTTP {resp.status_code}, expected 400 or 403)."
            )

    assert not failures, "CSRF / Origin validation bypass detected:\n" + "\n".join(failures)
