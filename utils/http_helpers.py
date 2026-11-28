"""Shared HTTP and security verification helpers for test suites."""

from __future__ import annotations

from urllib.parse import urljoin


def build_url(base_url: str, path: str) -> str:
    """Safely join a base URL and relative path without losing base path prefixes."""
    if path.startswith(("http://", "https://")):
        return path
    return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))


def parse_set_cookie_flags(raw_header: str) -> dict[str, object]:
    """Parse Set-Cookie header attributes into a normalized dictionary."""
    parts = [segment.strip() for segment in raw_header.split(";") if segment.strip()]
    name_val = parts[0] if parts else ""
    cookie_name = name_val.split("=", 1)[0].strip() if "=" in name_val else ""

    flags: dict[str, object] = {
        "name": cookie_name,
        "httpOnly": False,
        "secure": False,
        "sameSite": None,
    }
    for attr in parts[1:]:
        lower = attr.lower()
        if lower == "httponly":
            flags["httpOnly"] = True
        elif lower == "secure":
            flags["secure"] = True
        elif lower.startswith("samesite="):
            flags["sameSite"] = attr.split("=", 1)[1].strip()
    return flags
