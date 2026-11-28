"""Pydantic configuration models and YAML loader for target onboarding."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from utils.redaction import global_redactor

_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ${VAR} and ${VAR:-default} placeholders in loaded YAML."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None:
                return env_val
            if default_val is not None:
                return default_val
            raise ValueError(
                f"Environment variable '{var_name}' referenced in target config is not set and has no default."
            )

        return _ENV_VAR_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [_expand_env_vars(item) for item in value]
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    return value


def _validate_http_url(url: str, field_name: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{field_name} must be a valid http:// or https:// URL (got '{url}')")
    return url.rstrip("/")


class BaseURLsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frontend: str = Field(..., description="Base URL of the web frontend (e.g. http://localhost:3000)")
    api: str = Field(..., description="Base URL of the backend API (e.g. http://localhost:8000)")

    @field_validator("frontend")
    @classmethod
    def validate_frontend(cls, v: str) -> str:
        return _validate_http_url(v, "base_urls.frontend")

    @field_validator("api")
    @classmethod
    def validate_api(cls, v: str) -> str:
        return _validate_http_url(v, "base_urls.api")


class PersonaConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, description="Username or email for login")
    password: str | None = Field(default=None, description="Password for login")
    token: str | None = Field(default=None, description="Optional static bearer token")
    api_key: str | None = Field(default=None, description="Optional static API key")
    user_id: str | None = Field(default=None, description="Known user/resource identifier for IDOR tests")
    extra_fields: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_credentials(self) -> PersonaConfig:
        if not self.token and not self.api_key and not (self.username and self.password):
            raise ValueError(
                "Each configured persona (except anonymous) must provide either 'token', 'api_key', or both 'username' and 'password'."
            )
        return self


class FrontendLoginConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login_path: str = Field(default="/login")
    username_selector: str = Field(default="input[type='email'], input[name='username']")
    password_selector: str = Field(default="input[type='password']")
    submit_selector: str = Field(default="button[type='submit']")
    post_login_wait_ms: int = Field(default=1500, ge=0, le=30000)


class AuthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    adapter: Literal["jwt_login"] = Field(default="jwt_login")
    login_endpoint: str = Field(..., description="Relative or full login endpoint path")
    method: Literal["POST", "PUT"] = Field(default="POST")
    payload_format: Literal["json", "form"] = Field(default="json")
    username_field: str = Field(default="email")
    password_field: str = Field(default="password")
    token_json_path: str = Field(default="access_token")
    user_id_json_path: str | None = Field(
        default=None,
        description="Optional dotted JSON path to extract user/basket ID from login response",
    )
    token_prefix: str = Field(default="Bearer")
    header_name: str = Field(default="Authorization")
    frontend_login: FrontendLoginConfig | None = Field(default=None)
    personas: dict[str, PersonaConfig] = Field(
        ...,
        description="Personas keyed by user_a, user_b, admin (anonymous is implicit)",
    )

    @model_validator(mode="after")
    def validate_personas(self) -> AuthConfig:
        if "user_a" not in self.personas:
            raise ValueError("auth.personas must include at least 'user_a'.")
        return self


class FallbackEndpointConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"] = "GET"
    requires_auth: bool = True
    is_admin: bool = False


class DiscoveryConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    openapi_url: str | None = Field(
        default="/openapi.json",
        description="Relative path or full URL to OpenAPI/Swagger JSON",
    )
    postman_collection_path: str | None = Field(
        default=None,
        description="Optional fallback path to a Postman Collection JSON file",
    )
    public_paths: list[str] = Field(
        default_factory=lambda: ["/health", "/openapi.json", "/docs", "/redoc"]
    )
    excluded_paths: list[str] = Field(default_factory=list)
    admin_paths: list[str] = Field(default_factory=list)
    static_endpoints: list[FallbackEndpointConfig] = Field(
        default_factory=list,
        description="Static endpoint definitions when OpenAPI/Postman is unavailable",
    )
    fallback_endpoints: list[FallbackEndpointConfig] = Field(default_factory=list)


class BolaIdorResource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint_template: str = Field(..., description="e.g. /api/orders/{id}")
    method: Literal["GET", "PUT", "PATCH", "DELETE"] = "GET"
    owner_persona: str = "user_a"
    attacker_persona: str = "user_b"
    resource_id_a: str = Field(..., description="Resource ID owned by owner_persona")


class Tier1ChecksConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bola_idor_resources: list[BolaIdorResource] = Field(default_factory=list)
    allowed_cors_origins: list[str] = Field(default_factory=list)
    required_headers: list[str] = Field(
        default_factory=lambda: [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Strict-Transport-Security",
            "Referrer-Policy",
        ]
    )
    frontend_paths_to_check: list[str] = Field(default_factory=lambda: ["/"])
    sensitive_storage_key_patterns: list[str] = Field(
        default_factory=lambda: [
            "token",
            "jwt",
            "auth",
            "secret",
            "password",
            "session",
            "api_key",
            "apikey",
            "refresh",
        ]
    )


class RateLimitTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    persona: str = "anonymous"
    payload: dict[str, Any] | None = None
    requests_count: int = Field(default=20, ge=2, le=500)
    expected_status: int = Field(default=429)


class CsrfTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    method: Literal["POST", "PUT", "PATCH", "DELETE"] = "POST"
    persona: str = "user_a"
    payload: dict[str, Any] | None = None
    anti_csrf_header: str | None = None
    evil_origin: str = "https://evil.example.com"


class MassAssignmentTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    method: Literal["POST", "PUT", "PATCH"] = "PATCH"
    persona: str = "user_a"
    valid_payload: dict[str, Any] = Field(default_factory=dict)
    restricted_fields: dict[str, Any] = Field(
        ...,
        description="Fields the server must ignore or reject, e.g. {'role': 'admin'}",
    )
    verify_get_path: str | None = None


class ConcurrencyTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    persona: str = "user_a"
    payload: dict[str, Any] | None = None
    concurrent_requests: int = Field(default=10, ge=2, le=100)
    max_success_count: int = Field(default=1, ge=1)


class Tier2ChecksConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rate_limited_endpoints: list[RateLimitTarget] = Field(default_factory=list)
    csrf_endpoints: list[CsrfTarget] = Field(default_factory=list)
    mass_assignment_endpoints: list[MassAssignmentTarget] = Field(default_factory=list)
    concurrency_endpoints: list[ConcurrencyTarget] = Field(default_factory=list)


class SecurityChecksConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tier1: Tier1ChecksConfig = Field(default_factory=Tier1ChecksConfig)
    tier2: Tier2ChecksConfig = Field(default_factory=Tier2ChecksConfig)


class TimeoutsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    http_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    browser_timeout_ms: int = Field(default=15000, ge=1000, le=120000)


class TargetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_name: str = Field(..., min_length=1, max_length=100)
    environment: Literal["local", "dev", "qa", "staging"] = Field(
        default="local",
        description="Safety guard: restricts suite execution to non-production environments",
    )
    auto_seed: Literal["juice_shop"] | None = Field(
        default=None,
        description="Optional automatic local lab seeding hook (e.g. 'juice_shop')",
    )
    base_urls: BaseURLsConfig
    auth: AuthConfig
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    security_checks: SecurityChecksConfig = Field(default_factory=SecurityChecksConfig)
    timeouts: TimeoutsConfig = Field(default_factory=TimeoutsConfig)

    @field_validator("project_name")
    @classmethod
    def sanitize_project_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not re.match(r"^[A-Za-z0-9._-]+$", cleaned):
            raise ValueError(
                "project_name must contain only letters, numbers, dots, underscores, or hyphens."
            )
        return cleaned

    def register_secrets(self) -> None:
        """Register all configured static credentials with the global redactor."""
        for persona in self.auth.personas.values():
            global_redactor.register_secrets([persona.password, persona.token, persona.api_key])


def load_target_config(config_path: str | Path) -> TargetConfig:
    """Load, expand env vars, and validate a target YAML configuration file."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Target config file not found: {path.resolve()}")
    if not path.is_file():
        raise ValueError(f"Target config path is not a file: {path.resolve()}")

    raw_text = path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw_text)
    if not isinstance(loaded, dict):
        raise ValueError(f"Target config '{path}' must parse to a YAML mapping/object.")

    expanded = _expand_env_vars(loaded)
    try:
        config = TargetConfig.model_validate(expanded)
    except ValidationError as exc:
        formatted_errors = []
        for err in exc.errors():
            loc = " -> ".join(str(part) for part in err["loc"])
            formatted_errors.append(f"  - {loc}: {err['msg']}")
        details = "\n".join(formatted_errors)
        raise ValueError(f"Invalid target configuration in '{path}':\n{details}") from exc

    config.register_secrets()
    return config
