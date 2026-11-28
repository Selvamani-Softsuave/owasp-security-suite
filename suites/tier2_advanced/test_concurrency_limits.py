"""Tier 2 - Concurrency & race condition limit verification tests."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter
from config_models import ConcurrencyTarget, TargetConfig
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier2,
    pytest.mark.owasp("A06:2025", "Insecure Design (Concurrency Limits)"),
]


async def _fire_concurrent_requests(
    url: str,
    item: ConcurrencyTarget,
    headers: dict[str, str],
    cookies: dict[str, str],
    timeout_seconds: float,
) -> list[int]:
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        tasks = [
            client.request(
                item.method,
                url,
                headers=headers,
                cookies=cookies,
                json=item.payload,
            )
            for _ in range(item.concurrent_requests)
        ]
        responses = await asyncio.gather(*tasks, return_exceptions=False)
        return [r.status_code for r in responses]


def test_concurrency_limits_enforced_safely(
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
) -> None:
    """Use httpx.AsyncClient and asyncio.gather to verify concurrency limits are enforced safely."""
    targets = target_config.security_checks.tier2.concurrency_endpoints
    if not targets:
        pytest.skip("No concurrency_endpoints configured under security_checks.tier2.")

    failures: list[str] = []
    for item in targets:
        creds = auth_adapter.authenticate(item.persona)
        url = build_url(target_config.base_urls.api, item.path)
        statuses = asyncio.run(
            _fire_concurrent_requests(
                url=url,
                item=item,
                headers=creds.headers,
                cookies=creds.cookies,
                timeout_seconds=target_config.timeouts.http_timeout_seconds,
            )
        )

        server_errors = [s for s in statuses if s >= 500]
        if server_errors:
            failures.append(
                f"{item.method} {item.path} produced {len(server_errors)} 5xx server error(s) "
                f"under {item.concurrent_requests} concurrent requests: {statuses}"
            )

        success_count = sum(1 for s in statuses if 200 <= s < 300)
        if success_count > item.max_success_count:
            failures.append(
                f"{item.method} {item.path} allowed {success_count} 2xx successes under "
                f"{item.concurrent_requests} concurrent requests (max allowed: {item.max_success_count}). "
                f"Statuses: {statuses}"
            )

    assert not failures, "Concurrency limit enforcement failed:\n" + "\n".join(failures)
