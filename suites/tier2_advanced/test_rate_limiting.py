"""Tier 2 - Rate limiting verification tests."""

from __future__ import annotations

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter
from config_models import TargetConfig
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier2,
    pytest.mark.owasp("A06:2025", "Insecure Design (Rate Limiting)"),
]


def test_rate_limited_endpoints_enforce_429(
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Verify configured rate-limited endpoints return 429 Too Many Requests when threshold is exceeded."""
    targets = target_config.security_checks.tier2.rate_limited_endpoints
    if not targets:
        pytest.skip("No rate_limited_endpoints configured under security_checks.tier2.")

    failures: list[str] = []
    for item in targets:
        creds = auth_adapter.authenticate(item.persona)
        url = build_url(target_config.base_urls.api, item.path)
        statuses: list[int] = []
        triggered = False

        for _ in range(item.requests_count):
            resp = http_client.request(
                item.method,
                url,
                headers=creds.headers,
                cookies=creds.cookies,
                json=item.payload,
            )
            statuses.append(resp.status_code)
            if resp.status_code == item.expected_status:
                triggered = True
                break

        if not triggered:
            failures.append(
                f"{item.method} {item.path} did not return HTTP {item.expected_status} after "
                f"{item.requests_count} requests (observed statuses: {sorted(set(statuses))})."
            )

    assert not failures, "Rate limiting enforcement failed:\n" + "\n".join(failures)
