"""OWASP A10:2025 - Mishandling of Exceptional Conditions (Error Handling)."""

from __future__ import annotations

import re

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter, Persona
from config_models import TargetConfig
from discovery.openapi_loader import DiscoveryResult
from utils.http_helpers import build_url
from utils.redaction import global_redactor

pytestmark = [
    pytest.mark.tier1,
    pytest.mark.owasp("A10:2025", "Mishandling of Exceptional Conditions"),
]

_STACK_TRACE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r'File "[^"]+", line \d+'),
    re.compile(r"\bat\s+[A-Za-z0-9_$.]+\([^)]*:\d+:\d+\)"),
    re.compile(r"Exception in thread", re.IGNORECASE),
    re.compile(r"SQLSTATE\[", re.IGNORECASE),
    re.compile(r"NullPointerException|ReferenceError|TypeError:\s", re.IGNORECASE),
)


def test_malformed_json_returns_clean_4xx_without_stack_traces(
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Send malformed JSON to POST/PUT/PATCH endpoints and verify clean 4xx with no 500 or stack trace leaks."""
    write_endpoints = discovery_result.write_endpoints()
    if not write_endpoints:
        pytest.skip("No POST/PUT/PATCH endpoints discovered for malformed JSON testing.")

    user_creds = auth_adapter.authenticate(Persona.USER_A)
    failures: list[str] = []

    for ep in write_endpoints:
        url = build_url(target_config.base_urls.api, ep.materialized_path())
        headers = {
            **user_creds.headers,
            "Content-Type": "application/json",
        }
        resp = http_client.request(
            ep.method,
            url,
            headers=headers,
            cookies=user_creds.cookies,
            content=b'{"malformed_json": [1, 2,',
        )
        body_text = global_redactor.redact_text(resp.text)

        if resp.status_code >= 500:
            failures.append(
                f"{ep.method} {ep.path} crashed with HTTP {resp.status_code} on malformed JSON."
            )
        elif not (400 <= resp.status_code < 500):
            failures.append(
                f"{ep.method} {ep.path} returned unexpected HTTP {resp.status_code} on malformed JSON (expected 4xx)."
            )

        for pattern in _STACK_TRACE_PATTERNS:
            if pattern.search(body_text):
                failures.append(
                    f"{ep.method} {ep.path} leaked internal stack trace matching '{pattern.pattern}': {body_text[:250]}"
                )
                break

    assert not failures, "Improper error handling / stack trace leak detected:\n" + "\n".join(failures)
