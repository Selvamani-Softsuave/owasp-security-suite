"""OWASP A07:2025 - Authentication Failures verification tests."""

from __future__ import annotations

import httpx
import pytest

from config_models import TargetConfig
from discovery.openapi_loader import DiscoveryResult
from utils.http_helpers import build_url

pytestmark = [
    pytest.mark.tier1,
    pytest.mark.owasp("A07:2025", "Authentication Failures"),
]

_TAMPERED_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJhZG1pbiJ9."
    "invalid_signature_000000000000000000000"
)


@pytest.mark.parametrize(
    "case_name,headers",
    [
        ("missing_authorization_header", {}),
        ("malformed_prefix", {"Authorization": "Token invalid-format"}),
        ("empty_bearer_token", {"Authorization": "Bearer"}),
        ("non_jwt_bearer_token", {"Authorization": "Bearer not-a-valid-token"}),
        ("tampered_jwt_signature", {"Authorization": f"Bearer {_TAMPERED_JWT}"}),
    ],
)
def test_protected_endpoints_reject_invalid_bearer_tokens(
    case_name: str,
    headers: dict[str, str],
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    http_client: httpx.Client,
) -> None:
    """Verify protected endpoints reject missing, malformed, and invalid Bearer tokens with 401."""
    protected = discovery_result.protected_endpoints()
    if not protected:
        pytest.skip("No protected endpoints discovered; check discovery configuration.")

    header_name = target_config.auth.header_name
    request_headers = dict(headers)
    if header_name != "Authorization" and "Authorization" in request_headers:
        request_headers[header_name] = request_headers.pop("Authorization")

    failures: list[str] = []
    for ep in protected[:15]:
        url = build_url(target_config.base_urls.api, ep.materialized_path())
        resp = http_client.request(ep.method, url, headers=request_headers)
        if resp.status_code != 401:
            failures.append(
                f"[{case_name}] {ep.method} {ep.path} returned HTTP {resp.status_code} (expected 401)."
            )

    assert not failures, f"Authentication failure check '{case_name}' failed:\n" + "\n".join(failures)
