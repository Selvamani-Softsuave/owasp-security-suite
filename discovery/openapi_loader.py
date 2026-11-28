"""OpenAPI/Swagger route auto-discovery with Postman Collection JSON fallback."""

from __future__ import annotations

import fnmatch
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from config_models import TargetConfig

logger = logging.getLogger("owasp_security_suite.discovery")

_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
_PATH_PARAM_BRACES = re.compile(r"\{([^}]+)\}")
_PATH_PARAM_COLON = re.compile(r":([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(slots=True)
class DiscoveredEndpoint:
    """Normalized representation of an API route discovered from a spec."""

    path: str
    method: str
    operation_id: str | None = None
    summary: str | None = None
    is_public: bool = False
    is_admin: bool = False
    is_excluded: bool = False
    requires_auth: bool = True
    path_params: list[str] = field(default_factory=list)
    request_body_schema: dict[str, Any] | None = None

    def materialized_path(self, default_id: str = "1") -> str:
        """Replace path parameters like {id} or :id with a safe placeholder value."""
        rendered = _PATH_PARAM_BRACES.sub(default_id, self.path)
        rendered = _PATH_PARAM_COLON.sub(default_id, rendered)
        return rendered


@dataclass(slots=True)
class DiscoveryResult:
    """Result bundle produced by OpenAPILoader."""

    source: str
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def active_endpoints(self) -> list[DiscoveredEndpoint]:
        return [ep for ep in self.endpoints if not ep.is_excluded]

    def protected_endpoints(self) -> list[DiscoveredEndpoint]:
        return [
            ep
            for ep in self.active_endpoints()
            if ep.requires_auth and not ep.is_public and ep.method != "OPTIONS"
        ]

    def public_endpoints(self) -> list[DiscoveredEndpoint]:
        return [ep for ep in self.active_endpoints() if ep.is_public]

    def admin_endpoints(self) -> list[DiscoveredEndpoint]:
        return [ep for ep in self.active_endpoints() if ep.is_admin]

    def write_endpoints(self) -> list[DiscoveredEndpoint]:
        return [
            ep
            for ep in self.active_endpoints()
            if ep.method in {"POST", "PUT", "PATCH"}
        ]


def _matches_any(path: str, patterns: list[str]) -> bool:
    """Match an API path against exact paths, wildcard globs, or prefixes."""
    normalized = "/" + path.lstrip("/")
    for raw_pattern in patterns:
        pattern = "/" + raw_pattern.lstrip("/")
        if normalized == pattern:
            return True
        if fnmatch.fnmatch(normalized, pattern):
            return True
        if pattern.endswith("/*") and normalized.startswith(pattern[:-1]):
            return True
    return False


def _extract_path_params(path: str) -> list[str]:
    params = _PATH_PARAM_BRACES.findall(path)
    params.extend(_PATH_PARAM_COLON.findall(path))
    return list(dict.fromkeys(params))


class OpenAPILoader:
    """Discovers API routes from OpenAPI/Swagger JSON, falling back to Postman JSON."""

    def __init__(self, config: TargetConfig, base_dir: Path | None = None) -> None:
        self.config = config
        self.base_dir = base_dir or Path.cwd()

    def discover(self) -> DiscoveryResult:
        """Run discovery in priority order: OpenAPI/Swagger -> Postman -> fallback_endpoints."""
        warnings: list[str] = []

        openapi_spec = self._try_load_openapi(warnings)
        if openapi_spec is not None:
            endpoints = self._parse_openapi_spec(openapi_spec)
            if endpoints:
                return DiscoveryResult(
                    source="openapi",
                    endpoints=endpoints,
                    warnings=warnings,
                )
            warnings.append("OpenAPI specification loaded but contained zero HTTP routes.")

        postman_spec = self._try_load_postman(warnings)
        if postman_spec is not None:
            endpoints = self._parse_postman_collection(postman_spec)
            if endpoints:
                return DiscoveryResult(
                    source="postman",
                    endpoints=endpoints,
                    warnings=warnings,
                )
            warnings.append("Postman collection loaded but contained zero HTTP routes.")

        static_eps = self._load_configured_endpoints(self.config.discovery.static_endpoints)
        if static_eps:
            return DiscoveryResult(
                source="static",
                endpoints=static_eps,
                warnings=warnings,
            )

        fallback = self._load_configured_endpoints(self.config.discovery.fallback_endpoints)
        if fallback:
            return DiscoveryResult(
                source="config_fallback",
                endpoints=fallback,
                warnings=warnings,
            )

        warnings.append(
            "No endpoints discovered from OpenAPI, Postman, static_endpoints, or fallback_endpoints."
        )
        return DiscoveryResult(source="none", endpoints=[], warnings=warnings)

    def _classify_endpoint(
        self,
        path: str,
        method: str,
        spec_requires_auth: bool = True,
        operation_id: str | None = None,
        summary: str | None = None,
        request_body_schema: dict[str, Any] | None = None,
    ) -> DiscoveredEndpoint:
        normalized_path = "/" + path.lstrip("/")
        is_public = _matches_any(normalized_path, self.config.discovery.public_paths)
        is_excluded = _matches_any(normalized_path, self.config.discovery.excluded_paths)
        is_admin = _matches_any(normalized_path, self.config.discovery.admin_paths)

        # Login endpoint should always be treated as public for unauth checks
        login_path = self.config.auth.login_endpoint
        if not login_path.startswith(("http://", "https://")):
            if _matches_any(normalized_path, [login_path]):
                is_public = True

        requires_auth = False if is_public else spec_requires_auth
        return DiscoveredEndpoint(
            path=normalized_path,
            method=method.upper(),
            operation_id=operation_id,
            summary=summary,
            is_public=is_public,
            is_admin=is_admin,
            is_excluded=is_excluded,
            requires_auth=requires_auth,
            path_params=_extract_path_params(normalized_path),
            request_body_schema=request_body_schema,
        )

    def _resolve_local_path(self, raw_path: str) -> Path:
        candidate = Path(raw_path)
        if candidate.is_absolute():
            return candidate
        return (self.base_dir / candidate).resolve()

    def _try_load_openapi(self, warnings: list[str]) -> dict[str, Any] | None:
        openapi_ref = self.config.discovery.openapi_url
        if not openapi_ref:
            return None

        # Support local OpenAPI file if path exists on disk
        if not openapi_ref.startswith(("http://", "https://")):
            local_file = self._resolve_local_path(openapi_ref)
            if local_file.is_file():
                try:
                    data = json.loads(local_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and "paths" in data:
                        return data
                    warnings.append(f"Local OpenAPI file '{local_file}' is missing 'paths'.")
                    return None
                except (OSError, json.JSONDecodeError) as exc:
                    warnings.append(f"Failed to parse local OpenAPI file '{local_file}': {exc}")
                    return None

        if openapi_ref.startswith(("http://", "https://")):
            url = openapi_ref
        else:
            base = self.config.base_urls.api.rstrip("/") + "/"
            url = urljoin(base, openapi_ref.lstrip("/"))

        try:
            with httpx.Client(timeout=self.config.timeouts.http_timeout_seconds) as client:
                response = client.get(url, follow_redirects=True)
            if response.status_code >= 400:
                warnings.append(
                    f"OpenAPI URL '{url}' returned HTTP {response.status_code}; trying fallback."
                )
                return None
            data = response.json()
            if not isinstance(data, dict) or "paths" not in data:
                warnings.append(f"Response from '{url}' is not a valid OpenAPI/Swagger JSON object.")
                return None
            return data
        except (httpx.RequestError, ValueError) as exc:
            warnings.append(f"Failed to fetch OpenAPI JSON from '{url}': {exc}")
            return None

    def _parse_openapi_spec(self, spec: dict[str, Any]) -> list[DiscoveredEndpoint]:
        global_security = spec.get("security")
        base_prefix = ""
        # Swagger 2.0 basePath
        if isinstance(spec.get("basePath"), str) and spec["basePath"] != "/":
            base_prefix = "/" + spec["basePath"].strip("/")

        endpoints: list[DiscoveredEndpoint] = []
        paths_obj = spec.get("paths") or {}
        if not isinstance(paths_obj, dict):
            return endpoints

        for raw_path, path_item in paths_obj.items():
            if not isinstance(path_item, dict):
                continue
            full_path = f"{base_prefix}/{raw_path.lstrip('/')}" if base_prefix else raw_path

            for method_key, operation in path_item.items():
                method_upper = method_key.upper()
                if method_upper not in _HTTP_METHODS or not isinstance(operation, dict):
                    continue

                op_security = operation.get("security")
                if op_security is not None:
                    # OpenAPI convention: security: [] explicitly marks an operation public
                    spec_requires_auth = len(op_security) > 0
                elif isinstance(global_security, list):
                    spec_requires_auth = len(global_security) > 0
                else:
                    # Default to assuming protection unless explicitly marked public
                    spec_requires_auth = True

                req_schema: dict[str, Any] | None = None
                req_body = operation.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content", {})
                    if isinstance(content, dict):
                        app_json = content.get("application/json", {})
                        if isinstance(app_json, dict) and isinstance(app_json.get("schema"), dict):
                            req_schema = app_json["schema"]

                endpoints.append(
                    self._classify_endpoint(
                        path=full_path,
                        method=method_upper,
                        spec_requires_auth=spec_requires_auth,
                        operation_id=operation.get("operationId"),
                        summary=operation.get("summary"),
                        request_body_schema=req_schema,
                    )
                )
        return endpoints

    def _try_load_postman(self, warnings: list[str]) -> dict[str, Any] | None:
        postman_path = self.config.discovery.postman_collection_path
        if not postman_path:
            return None

        resolved = self._resolve_local_path(postman_path)
        if not resolved.is_file():
            warnings.append(f"Postman collection file not found: '{resolved}'")
            return None

        try:
            data = json.loads(resolved.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "item" in data:
                return data
            warnings.append(f"Postman file '{resolved}' is missing top-level 'item' array.")
            return None
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"Failed to parse Postman collection '{resolved}': {exc}")
            return None

    def _extract_postman_path(self, url_obj: Any) -> str | None:
        if isinstance(url_obj, str):
            cleaned = re.sub(r"\{\{[^}]+\}\}", "", url_obj).strip()
            if cleaned.startswith(("http://", "https://")):
                return urlparse(cleaned).path or "/"
            return "/" + cleaned.lstrip("/")

        if isinstance(url_obj, dict):
            path_parts = url_obj.get("path")
            if isinstance(path_parts, list) and path_parts:
                joined = "/".join(str(p).strip("/") for p in path_parts if str(p).strip("/"))
                return "/" + joined
            raw = url_obj.get("raw")
            if isinstance(raw, str):
                return self._extract_postman_path(raw)
        return None

    def _parse_postman_collection(self, collection: dict[str, Any]) -> list[DiscoveredEndpoint]:
        endpoints: list[DiscoveredEndpoint] = []

        def _walk_items(items: list[Any]) -> None:
            for item in items:
                if not isinstance(item, dict):
                    continue
                if "item" in item and isinstance(item["item"], list):
                    _walk_items(item["item"])
                    continue

                req = item.get("request")
                if not isinstance(req, dict):
                    continue

                method = str(req.get("method", "GET")).upper()
                if method not in _HTTP_METHODS:
                    continue

                path = self._extract_postman_path(req.get("url"))
                if not path:
                    continue

                auth_cfg = req.get("auth")
                spec_requires_auth = True
                if isinstance(auth_cfg, dict) and auth_cfg.get("type") == "noauth":
                    spec_requires_auth = False

                endpoints.append(
                    self._classify_endpoint(
                        path=path,
                        method=method,
                        spec_requires_auth=spec_requires_auth,
                        operation_id=item.get("name"),
                        summary=item.get("name"),
                    )
                )

        root_items = collection.get("item")
        if isinstance(root_items, list):
            _walk_items(root_items)
        return endpoints

    def _load_configured_endpoints(self, items: list[Any]) -> list[DiscoveredEndpoint]:
        endpoints: list[DiscoveredEndpoint] = []
        for ep in items:
            classified = self._classify_endpoint(
                path=ep.path,
                method=ep.method,
                spec_requires_auth=ep.requires_auth,
            )
            if ep.is_admin:
                classified.is_admin = True
            endpoints.append(classified)
        return endpoints
