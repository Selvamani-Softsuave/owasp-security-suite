"""OWASP A02:2025 - Security Misconfiguration (HTTP Security Headers)."""

from __future__ import annotations

import httpx
import pytest

from config_models import TargetConfig
from discovery.openapi_loader import DiscoveryResult
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier1,
    pytest.mark.owasp("A02:2025", "Security Misconfiguration"),
]


def _check_headers_for_url(
    client: httpx.Client,
    url: str,
    required_headers: list[str],
    label: str,
) -> list[str]:
    resp = client.get(url)
    missing = [h for h in required_headers if h.lower() not in {k.lower() for k in resp.headers.keys()}]
    issues: list[str] = []
    if missing:
        issues.append(f"{label} ({url}) missing security headers: {', '.join(missing)}")

    xcto = resp.headers.get("x-content-type-options")
    if xcto is not None and xcto.strip().lower() != "nosniff":
        issues.append(
            f"{label} ({url}) has X-Content-Type-Options='{xcto}' (expected 'nosniff')."
        )

    xfo = resp.headers.get("x-frame-options")
    if xfo is not None and xfo.strip().upper() not in {"DENY", "SAMEORIGIN"}:
        issues.append(
            f"{label} ({url}) has weak X-Frame-Options='{xfo}' (expected 'DENY' or 'SAMEORIGIN')."
        )
    return issues


def test_frontend_security_headers_present(
    target_config: TargetConfig,
    http_client: httpx.Client,
) -> None:
    """Verify required HTTP security headers are present on frontend responses."""
    required = target_config.security_checks.tier1.required_headers
    paths = target_config.security_checks.tier1.frontend_paths_to_check or ["/"]

    failures: list[str] = []
    for path in paths:
        url = build_url(target_config.base_urls.frontend, path)
        failures.extend(_check_headers_for_url(http_client, url, required, f"Frontend {path}"))

    assert not failures, "Frontend security header issues:\n" + "\n".join(failures)


def test_api_security_headers_present(
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    http_client: httpx.Client,
) -> None:
    """Verify required HTTP security headers are present on API responses."""
    required = target_config.security_checks.tier1.required_headers
    public_eps = discovery_result.public_endpoints()
    probe_paths = [ep.materialized_path() for ep in public_eps[:3]] or ["/"]

    failures: list[str] = []
    for path in dict.fromkeys(probe_paths):
        url = build_url(target_config.base_urls.api, path)
        failures.extend(_check_headers_for_url(http_client, url, required, f"API {path}"))

    assert not failures, "API security header issues:\n" + "\n".join(failures)
