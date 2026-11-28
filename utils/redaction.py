"""Centralized secret redaction utilities for logs and generated reports."""

from __future__ import annotations

import logging
import re
from threading import RLock
from typing import Any, Iterable

REDACTED_PLACEHOLDER = "[REDACTED]"


class Redactor:
    """Thread-safe redactor for tokens, passwords, API keys, and sensitive headers."""

    _SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
        # Bearer / Basic / Token authorization values
        re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]+"),
        # Raw JWTs (header.payload.signature)
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
        # JSON / YAML / key-value secret fields
        re.compile(
            r'(?i)(["\']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|authorization|x-api-key|client_secret)["\']?\s*[:=]\s*["\']?)([^"\'\s,}]+)(["\']?)'
        ),
    )

    def __init__(self) -> None:
        self._secrets: set[str] = set()
        self._lock = RLock()

    def register_secret(self, value: str | None) -> None:
        """Register a known secret literal so every occurrence is masked."""
        if not value or not isinstance(value, str):
            return
        cleaned = value.strip()
        if len(cleaned) < 4:
            return
        with self._lock:
            self._secrets.add(cleaned)

    def register_secrets(self, values: Iterable[str | None]) -> None:
        """Register multiple secret literals."""
        for value in values:
            self.register_secret(value)

    def redact_text(self, text: str) -> str:
        """Redact known secrets and sensitive token patterns from text."""
        if not text:
            return text

        result = text
        with self._lock:
            # Replace longer secrets first to avoid partial masking leaks
            ordered_secrets = sorted(self._secrets, key=len, reverse=True)

        for secret in ordered_secrets:
            if secret in result:
                result = result.replace(secret, REDACTED_PLACEHOLDER)

        # Apply structural patterns
        result = self._SENSITIVE_PATTERNS[0].sub(rf"\1{REDACTED_PLACEHOLDER}", result)
        result = self._SENSITIVE_PATTERNS[1].sub(rf"\1{REDACTED_PLACEHOLDER}", result)
        result = self._SENSITIVE_PATTERNS[2].sub(REDACTED_PLACEHOLDER, result)
        result = self._SENSITIVE_PATTERNS[3].sub(rf"\1{REDACTED_PLACEHOLDER}\3", result)
        return result

    def redact_data(self, obj: Any) -> Any:
        """Recursively redact secrets inside dicts, lists, and strings."""
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_data(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.redact_data(item) for item in obj)
        if isinstance(obj, dict):
            redacted: dict[Any, Any] = {}
            sensitive_keys = {
                "password",
                "passwd",
                "pwd",
                "secret",
                "api_key",
                "apikey",
                "x-api-key",
                "authorization",
                "access_token",
                "refresh_token",
                "id_token",
                "token",
                "client_secret",
                "cookie",
                "set-cookie",
            }
            for k, v in obj.items():
                key_lower = str(k).strip().lower()
                if key_lower in sensitive_keys and v is not None:
                    redacted[k] = REDACTED_PLACEHOLDER
                else:
                    redacted[k] = self.redact_data(v)
            return redacted
        return obj


class RedactingFormatter(logging.Formatter):
    """Logging formatter that strips secrets before writing log records."""

    def __init__(self, fmt: str | None = None, redactor: Redactor | None = None) -> None:
        super().__init__(fmt)
        self._redactor = redactor or global_redactor

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return self._redactor.redact_text(formatted)


global_redactor = Redactor()


def configure_safe_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure root suite logger with automatic secret redaction."""
    logger = logging.getLogger("owasp_security_suite")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            RedactingFormatter("[%(levelname)s] %(name)s: %(message)s", global_redactor)
        )
        logger.addHandler(handler)
    return logger
