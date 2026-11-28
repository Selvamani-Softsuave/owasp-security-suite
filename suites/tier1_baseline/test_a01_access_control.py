"""OWASP A01:2025 - Broken Access Control verification tests."""

from __future__ import annotations

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter, Persona
from config_models import TargetConfig
from discovery.openapi_loader import DiscoveryResult
from utils.http_helpers import build_url
from utils.redaction import global_redactor

pytestmark = [
    pytest.mark.tier1,
    pytest.mark.owasp("A01:2025", "Broken Access Control"),
]


def test_protected_endpoints_require_authentication(
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    http_client: httpx.Client,
) -> None:
    """Verify non-public discovered endpoints return 401 or 403 without a token."""
    protected = discovery_result.protected_endpoints()
    if not protected:
        pytest.skip("No protected endpoints discovered; check discovery configuration.")

    failures: list[str] = []
    for ep in protected:
        url = build_url(target_config.base_urls.api, ep.materialized_path())
        resp = http_client.request(ep.method, url)
        if resp.status_code not in {401, 403}:
            failures.append(
                f"{ep.method} {ep.path} returned HTTP {resp.status_code} without auth (expected 401 or 403)."
            )

    assert not failures, "Unauthenticated access allowed on protected endpoints:\n" + "\n".join(failures)


def test_bola_idor_cross_user_access_denied(
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Verify cross-user resource access (BOLA/IDOR) returns 403 or 404."""
    resources = target_config.security_checks.tier1.bola_idor_resources
    if not resources:
        pytest.skip("No bola_idor_resources configured under security_checks.tier1.")

    failures: list[str] = []
    for item in resources:
        if not auth_adapter.has_persona(item.attacker_persona):
            pytest.skip(f"Attacker persona '{item.attacker_persona}' is not configured.")

        attacker_creds = auth_adapter.authenticate(item.attacker_persona)
        path = item.endpoint_template.replace("{id}", item.resource_id_a)
        url = build_url(target_config.base_urls.api, path)
        resp = http_client.request(
            item.method,
            url,
            headers=attacker_creds.headers,
            cookies=attacker_creds.cookies,
        )
        if resp.status_code not in {403, 404}:
            snippet = global_redactor.redact_text(resp.text[:200])
            failures.append(
                f"{item.method} {path} as '{item.attacker_persona}' accessing '{item.owner_persona}' "
                f"resource returned HTTP {resp.status_code} (expected 403 or 404). Body: {snippet}"
            )

    assert not failures, "Potential BOLA/IDOR cross-user access detected:\n" + "\n".join(failures)


def test_admin_endpoints_reject_standard_user(
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    auth_adapter: BaseAuthAdapter,
    http_client: httpx.Client,
) -> None:
    """Verify admin endpoints reject standard user personas with 403."""
    admin_endpoints = discovery_result.admin_endpoints()
    if not admin_endpoints:
        pytest.skip("No admin endpoints discovered matching discovery.admin_paths.")

    user_creds = auth_adapter.authenticate(Persona.USER_A)
    failures: list[str] = []
    for ep in admin_endpoints:
        url = build_url(target_config.base_urls.api, ep.materialized_path())
        resp = http_client.request(
            ep.method,
            url,
            headers=user_creds.headers,
            cookies=user_creds.cookies,
        )
        if resp.status_code != 403:
            failures.append(
                f"{ep.method} {ep.path} as '{Persona.USER_A}' returned HTTP {resp.status_code} (expected 403)."
            )

    assert not failures, "Admin endpoints accessible or improperly gated for standard user:\n" + "\n".join(failures)


def test_cors_policy_not_overly_permissive(
    target_config: TargetConfig,
    discovery_result: DiscoveryResult,
    http_client: httpx.Client,
) -> None:
    """Verify CORS headers do not reflect arbitrary origins or mix wildcard '*' with credentials."""
    evil_origin = "https://untrusted-attacker.example.com"
    allowed = {o.rstrip("/") for o in target_config.security_checks.tier1.allowed_cors_origins}

    candidate_paths = ["/"]
    for ep in discovery_result.active_endpoints()[:5]:
        candidate_paths.append(ep.materialized_path())

    failures: list[str] = []
    seen_paths: set[str] = set()
    for path in candidate_paths:
        if path in seen_paths:
            continue
        seen_paths.add(path)
        url = build_url(target_config.base_urls.api, path)
        for method in ("OPTIONS", "GET"):
            resp = http_client.request(
                method,
                url,
                headers={
                    "Origin": evil_origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            acao = resp.headers.get("access-control-allow-origin", "").strip()
            acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()

            if acao == evil_origin and evil_origin not in allowed:
                failures.append(
                    f"{method} {path} reflected untrusted Origin '{evil_origin}' in Access-Control-Allow-Origin."
                )
            elif acao == "*" and acac == "true":
                failures.append(
                    f"{method} {path} returned wildcard Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true."
                )

    assert not failures, "Overly permissive CORS configuration detected:\n" + "\n".join(failures)
