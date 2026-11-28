"""Generate timestamped Markdown, JSON, checklist, and finding reports."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config_models import TargetConfig
from utils.redaction import global_redactor


@dataclass(slots=True)
class TestCaseRecord:
    """Normalized execution record for a single pytest test item."""

    nodeid: str
    test_name: str
    tier: str
    owasp_id: str
    owasp_name: str
    outcome: str  # passed | failed | skipped | error
    duration_s: float
    message: str = ""
    details: str = ""


_OWASP_GUIDANCE: dict[str, dict[str, str]] = {
    "A01:2025": {
        "severity": "High",
        "impact": (
            "Unauthorized users or external origins may read, modify, or delete protected resources, "
            "bypass role boundaries, or perform cross-origin state-changing actions."
        ),
        "remediation": (
            "- Enforce deny-by-default authorization middleware on every protected route.\n"
            "- Validate resource ownership (object-level authorization) against the authenticated user ID on every read/write.\n"
            "- Enforce role checks server-side for administrative routes and reject standard users with HTTP 403.\n"
            "- Restrict CORS `Access-Control-Allow-Origin` to an explicit allowlist and never pair `*` with `Access-Control-Allow-Credentials: true`.\n"
            "- Bind input DTOs/schemas explicitly (allowlisting fields) and validate `Origin`/anti-CSRF tokens on state-changing requests."
        ),
    },
    "A02:2025": {
        "severity": "Medium",
        "impact": (
            "Missing or weak HTTP security headers expose users to clickjacking, MIME-sniffing attacks, "
            "downgrade risks, and overly permissive script/resource loading."
        ),
        "remediation": (
            "- Configure `Content-Security-Policy` with strict `default-src`/`script-src` and `frame-ancestors` directives.\n"
            "- Set `X-Frame-Options: DENY` (or `SAMEORIGIN`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, "
            "and `Strict-Transport-Security: max-age=31536000; includeSubDomains`."
        ),
    },
    "A04:2025": {
        "severity": "High",
        "impact": (
            "Storing auth tokens in Web Storage or omitting cookie security flags increases exposure to "
            "XSS token theft, CSRF, and cleartext interception."
        ),
        "remediation": (
            "- Store session credentials in `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`) cookies rather than `localStorage` or `sessionStorage`.\n"
            "- Never persist raw secrets, JWTs, or passwords in browser Web Storage."
        ),
    },
    "A06:2025": {
        "severity": "Medium",
        "impact": (
            "Missing rate limits or unsafe concurrency handling enables brute-force attacks, credential stuffing, "
            "resource exhaustion, or race-condition double-spending/redemption."
        ),
        "remediation": (
            "- Apply per-IP and per-account rate limiting returning HTTP `429 Too Many Requests` with `Retry-After`.\n"
            "- Protect single-use or quota-constrained operations with atomic database transactions, row locks, or distributed idempotency keys."
        ),
    },
    "A07:2025": {
        "severity": "High",
        "impact": (
            "Endpoints accepting missing, malformed, or tampered authentication tokens allow unauthenticated "
            "access or authentication bypass."
        ),
        "remediation": (
            "- Require strict Bearer JWT verification (algorithm pinning, signature check, `exp`/`iss`/`aud` claims) on all non-public routes.\n"
            "- Return `401 Unauthorized` consistently for missing, malformed, expired, or invalid tokens."
        ),
    },
    "A10:2025": {
        "severity": "Medium",
        "impact": (
            "Unhandled exceptions (HTTP 500) or leaked stack traces expose internal file paths, framework versions, "
            "and database/query details that aid attackers."
        ),
        "remediation": (
            "- Validate request content types and JSON schemas at the API boundary, returning clean `400`/`422` errors.\n"
            "- Register global exception handlers that log full diagnostics server-side while returning generic sanitized error responses to clients."
        ),
    },
}

_DEFAULT_GUIDANCE = {
    "severity": "Medium",
    "impact": "Security verification check failed and may expose the application to security risk.",
    "remediation": (
        "- Review the failed security assertion and apply OWASP Top 10:2025 secure coding controls.\n"
        "- Re-run the automated suite after remediation to confirm the fix."
    ),
}


class ReportGenerator:
    """Builds timestamped output artifacts for an OWASP Security Suite run."""

    def __init__(self, suite_root: Path) -> None:
        self.suite_root = suite_root

    def _safe_project_dir_name(self, project_name: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]", "_", project_name)

    def generate(
        self,
        config: TargetConfig | None,
        records: list[TestCaseRecord],
        tier_label: str = "custom",
        timestamp: str | None = None,
    ) -> Path:
        """Write summary.md, results.json, manual_checklist.md, and findings/VULN-XXX.md."""
        project_name = config.project_name if config else "unknown-project"
        environment = config.environment if config else "local"
        ts = timestamp or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        report_dir = (
            self.suite_root
            / "reports"
            / self._safe_project_dir_name(project_name)
            / ts
        )
        findings_dir = report_dir / "findings"
        report_dir.mkdir(parents=True, exist_ok=True)
        findings_dir.mkdir(parents=True, exist_ok=True)

        sanitized_records = [
            TestCaseRecord(
                nodeid=rec.nodeid,
                test_name=rec.test_name,
                tier=rec.tier,
                owasp_id=rec.owasp_id,
                owasp_name=rec.owasp_name,
                outcome=rec.outcome,
                duration_s=round(rec.duration_s, 4),
                message=global_redactor.redact_text(rec.message),
                details=global_redactor.redact_text(rec.details),
            )
            for rec in records
        ]

        # 1. Copy Tier 3 manual checklist
        self._write_manual_checklist(report_dir, project_name, environment, ts)

        # 2. Generate pre-filled finding stubs for failures/errors
        finding_links: dict[str, str] = {}
        vuln_counter = 1
        for rec in sanitized_records:
            if rec.outcome in {"failed", "error"}:
                vuln_id = f"VULN-{vuln_counter:03d}"
                vuln_counter += 1
                filename = f"{vuln_id}.md"
                finding_path = findings_dir / filename
                finding_content = self._render_finding(
                    vuln_id=vuln_id,
                    rec=rec,
                    project_name=project_name,
                    environment=environment,
                    timestamp=ts,
                    config=config,
                )
                finding_path.write_text(
                    global_redactor.redact_text(finding_content),
                    encoding="utf-8",
                )
                finding_links[rec.nodeid] = f"findings/{filename}"

        # 3. Write machine-readable results.json
        counts = self._compute_counts(sanitized_records)
        results_payload: dict[str, Any] = {
            "project_name": project_name,
            "environment": environment,
            "tier": tier_label,
            "timestamp_utc": ts,
            "base_urls": (
                {
                    "frontend": config.base_urls.frontend,
                    "api": config.base_urls.api,
                }
                if config
                else None
            ),
            "summary": counts,
            "tests": [
                {
                    **asdict(rec),
                    "finding_file": finding_links.get(rec.nodeid),
                }
                for rec in sanitized_records
            ],
        }
        (report_dir / "results.json").write_text(
            json.dumps(global_redactor.redact_data(results_payload), indent=2),
            encoding="utf-8",
        )

        # 4. Write summary.md grouped by OWASP ID
        summary_md = self._render_summary_md(
            project_name=project_name,
            environment=environment,
            tier_label=tier_label,
            timestamp=ts,
            config=config,
            counts=counts,
            records=sanitized_records,
            finding_links=finding_links,
        )
        (report_dir / "summary.md").write_text(
            global_redactor.redact_text(summary_md),
            encoding="utf-8",
        )

        return report_dir

    def _compute_counts(self, records: list[TestCaseRecord]) -> dict[str, int]:
        return {
            "total": len(records),
            "passed": sum(1 for r in records if r.outcome == "passed"),
            "failed": sum(1 for r in records if r.outcome == "failed"),
            "skipped": sum(1 for r in records if r.outcome == "skipped"),
            "error": sum(1 for r in records if r.outcome == "error"),
        }

    def _write_manual_checklist(
        self,
        report_dir: Path,
        project_name: str,
        environment: str,
        timestamp: str,
    ) -> None:
        src = self.suite_root / "suites" / "tier3_manual" / "wstg_checklist.md"
        dst = report_dir / "manual_checklist.md"
        if src.is_file():
            content = src.read_text(encoding="utf-8")
            content = (
                content.replace("{{PROJECT_NAME}}", project_name)
                .replace("{{ENVIRONMENT}}", environment)
                .replace("{{TIMESTAMP}}", timestamp)
            )
            dst.write_text(content, encoding="utf-8")
        else:
            dst.write_text(
                f"# Manual Checklist ({project_name})\n\nSource template missing at `{src}`.\n",
                encoding="utf-8",
            )

    def _render_finding(
        self,
        vuln_id: str,
        rec: TestCaseRecord,
        project_name: str,
        environment: str,
        timestamp: str,
        config: TargetConfig | None,
    ) -> str:
        template_path = self.suite_root / "docs" / "templates" / "vuln-report.md"
        guidance = _OWASP_GUIDANCE.get(rec.owasp_id, _DEFAULT_GUIDANCE)
        api_url = config.base_urls.api if config else "<configured-api-url>"
        frontend_url = config.base_urls.frontend if config else "<configured-frontend-url>"

        evidence = rec.details or rec.message or "Test assertion failed without extra output."
        repro = (
            f"1. Configure target YAML for `{project_name}` (API: `{api_url}`, Frontend: `{frontend_url}`).\n"
            f"2. Run: `pytest {rec.nodeid} --target targets/<project>.yaml`\n"
            f"3. Observe the security verification failure recorded below (credentials redacted)."
        )

        if template_path.is_file():
            template = template_path.read_text(encoding="utf-8")
            return (
                template.replace("{{VULN_ID}}", vuln_id)
                .replace("{{TITLE}}", f"Failed check `{rec.test_name}` ({rec.owasp_id})")
                .replace("{{OWASP_ID}}", rec.owasp_id)
                .replace("{{OWASP_NAME}}", rec.owasp_name)
                .replace("{{SEVERITY}}", guidance["severity"])
                .replace("{{PROJECT_NAME}}", project_name)
                .replace("{{ENVIRONMENT}}", environment)
                .replace("{{TIMESTAMP}}", timestamp)
                .replace("{{AFFECTED_COMPONENT}}", f"`{rec.nodeid}` (Target API: `{api_url}`)")
                .replace(
                    "{{DESCRIPTION}}",
                    f"Automated verification `{rec.test_name}` in `{rec.tier}` failed with outcome `{rec.outcome}`:\n\n> {rec.message or 'See evidence below.'}",
                )
                .replace("{{IMPACT}}", guidance["impact"])
                .replace(
                    "{{TESTING_APPROACH}}",
                    f"Automated {rec.tier} verification executed via `owasp-security-suite` (`{rec.nodeid}`).",
                )
                .replace("{{REPRODUCTION_STEPS}}", repro)
                .replace("{{EVIDENCE}}", evidence[:4000])
                .replace("{{REMEDIATION}}", guidance["remediation"])
            )

        return (
            f"# {vuln_id}: {rec.test_name}\n\n"
            f"- **OWASP:** {rec.owasp_id} ({rec.owasp_name})\n"
            f"- **Severity:** {guidance['severity']}\n\n"
            f"## Evidence\n```text\n{evidence[:4000]}\n```\n"
        )

    def _render_summary_md(
        self,
        project_name: str,
        environment: str,
        tier_label: str,
        timestamp: str,
        config: TargetConfig | None,
        counts: dict[str, int],
        records: list[TestCaseRecord],
        finding_links: dict[str, str],
    ) -> str:
        grouped: dict[tuple[str, str], dict[str, int]] = defaultdict(
            lambda: {"passed": 0, "failed": 0, "skipped": 0, "error": 0}
        )
        for rec in records:
            key = (rec.owasp_id, rec.owasp_name)
            if rec.outcome in grouped[key]:
                grouped[key][rec.outcome] += 1

        lines: list[str] = [
            f"# OWASP Security Verification Summary — `{project_name}`",
            "",
            f"- **Environment:** `{environment}`",
            f"- **Tier:** `{tier_label}`",
            f"- **Timestamp (UTC):** `{timestamp}`",
        ]
        if config:
            lines.extend(
                [
                    f"- **Frontend URL:** `{config.base_urls.frontend}`",
                    f"- **API URL:** `{config.base_urls.api}`",
                ]
            )

        lines.extend(
            [
                "",
                "## Overall Execution Metrics",
                "",
                "| Total | Passed | Failed | Skipped | Errors |",
                "| :---: | :---: | :---: | :---: | :---: |",
                f"| {counts['total']} | {counts['passed']} | {counts['failed']} | {counts['skipped']} | {counts['error']} |",
                "",
                "## Matrix by OWASP Category",
                "",
                "| OWASP ID | Category | Passed | Failed | Skipped | Errors |",
                "| :--- | :--- | :---: | :---: | :---: | :---: |",
            ]
        )

        if grouped:
            for (owasp_id, owasp_name), stats in sorted(grouped.items()):
                lines.append(
                    f"| `{owasp_id}` | {owasp_name} | {stats['passed']} | {stats['failed']} | {stats['skipped']} | {stats['error']} |"
                )
        else:
            lines.append("| — | No tests executed | 0 | 0 | 0 | 0 |")

        lines.extend(["", "## Detailed Test Results", ""])
        if records:
            lines.extend(
                [
                    "| Test | Tier | OWASP | Outcome | Duration (s) | Finding |",
                    "| :--- | :--- | :--- | :--- | :---: | :--- |",
                ]
            )
            for rec in records:
                finding_ref = (
                    f"[{finding_links[rec.nodeid]}]({finding_links[rec.nodeid]})"
                    if rec.nodeid in finding_links
                    else "—"
                )
                lines.append(
                    f"| `{rec.test_name}` | {rec.tier} | `{rec.owasp_id}` | **{rec.outcome.upper()}** | {rec.duration_s:.2f} | {finding_ref} |"
                )
        else:
            lines.append("_No test records collected._")

        lines.extend(
            [
                "",
                "## Manual Verification Sign-Off",
                "",
                "- Complete [manual_checklist.md](manual_checklist.md) for Tier 3 WSTG & OWASP Top 10:2025 non-automatable controls.",
                "",
            ]
        )
        return "\n".join(lines)
