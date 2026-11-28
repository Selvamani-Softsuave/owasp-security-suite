"""Idempotent seed script for local OWASP Juice Shop lab accounts and basket IDs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from config_models import TargetConfig, load_target_config
from utils.http_helpers import build_url
from utils.redaction import configure_safe_logging, global_redactor


def _ensure_user_and_login(
    client: httpx.Client,
    api_base_url: str,
    email: str,
    password: str,
) -> dict[str, str]:
    """Register a Juice Shop user if missing, then log in and return basket/user metadata."""
    global_redactor.register_secret(password)
    login_url = build_url(api_base_url, "/rest/user/login")
    register_url = build_url(api_base_url, "/api/Users/")

    # Try login first so repeated runs against an existing container are idempotent
    login_resp = client.post(login_url, json={"email": email, "password": password})
    if login_resp.status_code >= 400:
        reg_payload = {
            "email": email,
            "password": password,
            "passwordRepeat": password,
            "securityQuestion": {
                "id": 1,
                "question": "Your eldest siblings middle name?",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
            },
            "securityAnswer": "test-answer",
        }
        reg_resp = client.post(register_url, json=reg_payload)
        if reg_resp.status_code >= 400:
            safe_body = global_redactor.redact_text(reg_resp.text[:300])
            raise RuntimeError(
                f"Failed to register Juice Shop test user '{email}' (HTTP {reg_resp.status_code}): {safe_body}"
            )
        login_resp = client.post(login_url, json={"email": email, "password": password})

    if login_resp.status_code >= 400:
        safe_body = global_redactor.redact_text(login_resp.text[:300])
        raise RuntimeError(
            f"Failed to log in Juice Shop test user '{email}' (HTTP {login_resp.status_code}): {safe_body}"
        )

    data = login_resp.json()
    auth_obj = data.get("authentication") or {}
    token = auth_obj.get("token")
    bid = auth_obj.get("bid")
    if isinstance(token, str):
        global_redactor.register_secret(token)
    if bid is None:
        raise RuntimeError(
            f"Login response for '{email}' did not include 'authentication.bid': {global_redactor.redact_data(data)}"
        )

    return {
        "email": email,
        "basket_id": str(bid),
    }


def seed_juice_shop(config: TargetConfig) -> dict[str, str]:
    """Ensure user_a and user_b exist in Juice Shop and return their basket IDs."""
    user_a = config.auth.personas.get("user_a")
    user_b = config.auth.personas.get("user_b")
    if not user_a or not user_b or not (user_a.username and user_a.password and user_b.username and user_b.password):
        raise ValueError("Juice Shop seeding requires 'user_a' and 'user_b' username/password in target config.")

    with httpx.Client(timeout=config.timeouts.http_timeout_seconds) as client:
        res_a = _ensure_user_and_login(
            client,
            config.base_urls.api,
            user_a.username,
            user_a.password,
        )
        res_b = _ensure_user_and_login(
            client,
            config.base_urls.api,
            user_b.username,
            user_b.password,
        )

    return {
        "user_a_basket_id": res_a["basket_id"],
        "user_b_basket_id": res_b["basket_id"],
    }


def main(argv: list[str] | None = None) -> int:
    logger = configure_safe_logging()
    parser = argparse.ArgumentParser(description="Seed local OWASP Juice Shop test users and print basket IDs.")
    parser.add_argument(
        "--target",
        default="targets/juice-shop.yaml",
        help="Path to Juice Shop target YAML config (default: targets/juice-shop.yaml).",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.is_absolute():
        target_path = (SUITE_ROOT / target_path).resolve()

    config = load_target_config(target_path)
    seeded = seed_juice_shop(config)
    logger.info(
        "Seeded Juice Shop users: user_a_basket_id=%s, user_b_basket_id=%s",
        seeded["user_a_basket_id"],
        seeded["user_b_basket_id"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
