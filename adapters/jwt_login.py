"""JWT/Bearer login authentication adapter."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

import httpx

from adapters.base_auth import AuthCredentials, AuthError, BaseAuthAdapter
from config_models import PersonaConfig
from utils.redaction import global_redactor


def _extract_dotted_path(payload: Any, dotted_path: str) -> Any:
    """Traverse nested dicts using a dotted path like 'data.access_token'."""
    current = payload
    for segment in dotted_path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


class JWTLoginAdapter(BaseAuthAdapter):
    """Loads Bearer JWT or API key credentials for configured personas."""

    def _build_login_url(self) -> str:
        endpoint = self.config.auth.login_endpoint
        if endpoint.startswith(("http://", "https://")):
            return endpoint
        base = self.config.base_urls.api.rstrip("/") + "/"
        return urljoin(base, endpoint.lstrip("/"))

    def _headers_for_token(self, token: str) -> dict[str, str]:
        prefix = self.config.auth.token_prefix.strip()
        value = f"{prefix} {token}".strip() if prefix else token
        return {self.config.auth.header_name: value}

    def _login_persona(self, persona: str) -> AuthCredentials:
        persona_cfg: PersonaConfig = self.config.auth.personas[persona]

        if persona_cfg.token:
            global_redactor.register_secret(persona_cfg.token)
            return AuthCredentials(
                persona=persona,
                headers=self._headers_for_token(persona_cfg.token),
                token=persona_cfg.token,
                user_id=persona_cfg.user_id,
            )

        if persona_cfg.api_key:
            global_redactor.register_secret(persona_cfg.api_key)
            return AuthCredentials(
                persona=persona,
                headers={self.config.auth.header_name: persona_cfg.api_key},
                token=persona_cfg.api_key,
                user_id=persona_cfg.user_id,
            )

        login_url = self._build_login_url()
        body: dict[str, Any] = {
            self.config.auth.username_field: persona_cfg.username,
            self.config.auth.password_field: persona_cfg.password,
            **persona_cfg.extra_fields,
        }

        request_kwargs: dict[str, Any] = {
            "timeout": self.config.timeouts.http_timeout_seconds,
            "follow_redirects": True,
        }
        if self.config.auth.payload_format == "form":
            request_kwargs["data"] = body
        else:
            request_kwargs["json"] = body

        try:
            with httpx.Client() as client:
                response = client.request(self.config.auth.method, login_url, **request_kwargs)
        except httpx.RequestError as exc:
            raise AuthError(
                f"Failed to connect to login endpoint '{login_url}' for persona '{persona}': {exc}"
            ) from exc

        if response.status_code >= 400:
            safe_body = global_redactor.redact_text(response.text[:300])
            raise AuthError(
                f"Login failed for persona '{persona}' at '{login_url}' "
                f"(HTTP {response.status_code}): {safe_body}"
            )

        cookies = {k: v for k, v in response.cookies.items()}
        raw_set_cookies = response.headers.get_list("set-cookie")

        token: str | None = None
        extracted_user_id: str | None = persona_cfg.user_id
        try:
            data = response.json()
        except ValueError:
            data = None

        if data is not None:
            extracted = _extract_dotted_path(data, self.config.auth.token_json_path)
            if isinstance(extracted, str) and extracted.strip():
                token = extracted.strip()
            if self.config.auth.user_id_json_path:
                uid_val = _extract_dotted_path(data, self.config.auth.user_id_json_path)
                if uid_val is not None:
                    extracted_user_id = str(uid_val)

        if not token and not cookies:
            raise AuthError(
                f"Login succeeded (HTTP {response.status_code}) for persona '{persona}' at '{login_url}', "
                f"but token path '{self.config.auth.token_json_path}' was missing and no cookies were set."
            )

        headers = self._headers_for_token(token) if token else {}
        return AuthCredentials(
            persona=persona,
            headers=headers,
            cookies=cookies,
            token=token,
            user_id=extracted_user_id,
            raw_set_cookies=raw_set_cookies,
        )
