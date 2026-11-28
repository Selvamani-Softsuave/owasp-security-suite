"""Base authentication adapter interface and persona registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum

from config_models import TargetConfig
from utils.redaction import global_redactor


class Persona(StrEnum):
    """Standard test personas for multi-role security verification."""

    ANONYMOUS = "anonymous"
    USER_A = "user_a"
    USER_B = "user_b"
    ADMIN = "admin"


class AuthError(RuntimeError):
    """Raised when persona authentication or configuration fails."""


@dataclass(slots=True)
class AuthCredentials:
    """Resolved HTTP authentication state for a persona."""

    persona: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    token: str | None = None
    user_id: str | None = None
    raw_set_cookies: list[str] = field(default_factory=list)


class BaseAuthAdapter(ABC):
    """Abstract base class for pluggable authentication token loaders."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config
        self._cache: dict[str, AuthCredentials] = {}

    def has_persona(self, persona: str) -> bool:
        """Return True if the persona is available (anonymous is always available)."""
        if persona == Persona.ANONYMOUS:
            return True
        return persona in self.config.auth.personas

    def authenticate(self, persona: str, force_refresh: bool = False) -> AuthCredentials:
        """Authenticate and return cached credentials for the requested persona."""
        if persona == Persona.ANONYMOUS:
            return AuthCredentials(persona=Persona.ANONYMOUS)

        if not force_refresh and persona in self._cache:
            return self._cache[persona]

        if persona not in self.config.auth.personas:
            raise AuthError(
                f"Persona '{persona}' is not configured under auth.personas in target YAML."
            )

        creds = self._login_persona(persona)
        if creds.token:
            global_redactor.register_secret(creds.token)
        for cookie_val in creds.cookies.values():
            global_redactor.register_secret(cookie_val)
        self._cache[persona] = creds
        return creds

    def get_headers(self, persona: str) -> dict[str, str]:
        """Return HTTP headers needed to authenticate as the given persona."""
        return dict(self.authenticate(persona).headers)

    def get_cookies(self, persona: str) -> dict[str, str]:
        """Return HTTP cookies associated with the given persona."""
        return dict(self.authenticate(persona).cookies)

    def clear_cache(self) -> None:
        """Clear cached persona tokens."""
        self._cache.clear()

    @abstractmethod
    def _login_persona(self, persona: str) -> AuthCredentials:
        """Perform the adapter-specific login flow for a configured persona."""


def get_auth_adapter(config: TargetConfig) -> BaseAuthAdapter:
    """Instantiate the configured authentication adapter for a target."""
    from adapters.jwt_login import JWTLoginAdapter

    adapters: dict[str, type[BaseAuthAdapter]] = {
        "jwt_login": JWTLoginAdapter,
    }
    adapter_name = config.auth.adapter
    adapter_cls = adapters.get(adapter_name)
    if adapter_cls is None:
        supported = ", ".join(sorted(adapters))
        raise AuthError(f"Unsupported auth adapter '{adapter_name}'. Supported: {supported}")
    return adapter_cls(config)
