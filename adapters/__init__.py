"""Pluggable authentication adapters package."""

from adapters.base_auth import AuthCredentials, AuthError, BaseAuthAdapter, Persona, get_auth_adapter
from adapters.jwt_login import JWTLoginAdapter

__all__ = [
    "AuthCredentials",
    "AuthError",
    "BaseAuthAdapter",
    "JWTLoginAdapter",
    "Persona",
    "get_auth_adapter",
]
