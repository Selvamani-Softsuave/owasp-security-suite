"""OWASP A04:2025 - Cryptographic Failures (Token Storage & Cookie Flags)."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page

from adapters.base_auth import BaseAuthAdapter, Persona
from config_models import TargetConfig
from utils.http_helpers import build_url, parse_set_cookie_flags

pytestmark = [
    pytest.mark.tier1,
    pytest.mark.owasp("A04:2025", "Cryptographic Failures"),
]

_JWT_VALUE_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")


def _authenticate_browser_if_configured(page: Page, target_config: TargetConfig) -> None:
    """Optionally sign in via the frontend login UI when frontend_login is configured."""
    login_cfg = target_config.auth.frontend_login
    user_a = target_config.auth.personas.get(Persona.USER_A)
    if not login_cfg or not user_a or not (user_a.username and user_a.password):
        return

    login_url = build_url(target_config.base_urls.frontend, login_cfg.login_path)
    page.goto(login_url, wait_until="domcontentloaded")
    username_loc = page.locator(login_cfg.username_selector).first
    password_loc = page.locator(login_cfg.password_selector).first
    submit_loc = page.locator(login_cfg.submit_selector).first

    if username_loc.count() > 0 and password_loc.count() > 0 and submit_loc.count() > 0:
        username_loc.fill(user_a.username)
        password_loc.fill(user_a.password)
        submit_loc.click()
        page.wait_for_timeout(login_cfg.post_login_wait_ms)


def test_no_auth_tokens_or_secrets_in_web_storage(
    page: Page,
    target_config: TargetConfig,
) -> None:
    """Verify auth tokens/secrets are not stored in localStorage or sessionStorage."""
    page.set_default_timeout(target_config.timeouts.browser_timeout_ms)
    base_frontend = build_url(target_config.base_urls.frontend, "/")
    page.goto(base_frontend, wait_until="domcontentloaded")
    _authenticate_browser_if_configured(page, target_config)

    patterns = [p.lower() for p in target_config.security_checks.tier1.sensitive_storage_key_patterns]
    findings: list[str] = []

    for storage_name in ("localStorage", "sessionStorage"):
        entries: dict[str, str] = page.evaluate(
            f"""() => {{
                const out = {{}};
                const store = window.{storage_name};
                for (let i = 0; i < store.length; i++) {{
                    const k = store.key(i);
                    out[k] = String(store.getItem(k) || "");
                }}
                return out;
            }}"""
        )
        for key, value in entries.items():
            key_lower = key.lower()
            matched_pattern = next((p for p in patterns if p in key_lower), None)
            has_jwt_value = bool(_JWT_VALUE_RE.search(value))
            if matched_pattern or has_jwt_value:
                reason = "JWT pattern in value" if has_jwt_value else f"sensitive key pattern '{matched_pattern}'"
                findings.append(f"{storage_name} contains key '{key}' ({reason}; value redacted).")

    assert not findings, "Sensitive auth material detected in browser Web Storage:\n" + "\n".join(findings)


def test_session_cookies_have_security_flags(
    page: Page,
    target_config: TargetConfig,
    auth_adapter: BaseAuthAdapter,
) -> None:
    """Verify session/auth cookies set HttpOnly, Secure, and SameSite flags."""
    page.set_default_timeout(target_config.timeouts.browser_timeout_ms)
    page.goto(build_url(target_config.base_urls.frontend, "/"), wait_until="domcontentloaded")
    _authenticate_browser_if_configured(page, target_config)

    browser_cookies = page.context.cookies()
    api_creds = auth_adapter.authenticate(Persona.USER_A)
    parsed_api_cookies = [parse_set_cookie_flags(raw) for raw in api_creds.raw_set_cookies]

    if not browser_cookies and not parsed_api_cookies:
        pytest.skip("No cookies set by frontend or API login response (stateless header auth).")

    failures: list[str] = []
    for cookie in browser_cookies:
        name = cookie.get("name", "<unnamed>")
        missing: list[str] = []
        if not cookie.get("httpOnly"):
            missing.append("HttpOnly")
        if not cookie.get("secure"):
            missing.append("Secure")
        same_site = cookie.get("sameSite")
        if not same_site or same_site not in {"Strict", "Lax"}:
            missing.append(f"SameSite=Strict|Lax (got '{same_site}')")
        if missing:
            failures.append(f"Browser cookie '{name}' missing/weak flags: {', '.join(missing)}")

    for cookie in parsed_api_cookies:
        name = str(cookie.get("name") or "<unnamed>")
        missing = []
        if not cookie.get("httpOnly"):
            missing.append("HttpOnly")
        if not cookie.get("secure"):
            missing.append("Secure")
        same_site = str(cookie.get("sameSite") or "")
        if same_site.lower() not in {"strict", "lax"}:
            missing.append(f"SameSite=Strict|Lax (got '{same_site or 'unset'}')")
        if missing:
            failures.append(f"API Set-Cookie '{name}' missing/weak flags: {', '.join(missing)}")

    assert not failures, "Insecure session cookie flags detected:\n" + "\n".join(failures)
