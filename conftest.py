"""Pytest configuration, fixtures, and OWASP reporting hooks."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

import httpx
import pytest

from adapters.base_auth import BaseAuthAdapter, get_auth_adapter
from config_models import TargetConfig, load_target_config
from discovery.openapi_loader import DiscoveryResult, OpenAPILoader
from reporting.generate_report import ReportGenerator, TestCaseRecord
from utils.redaction import configure_safe_logging, global_redactor

SUITE_ROOT = Path(__file__).resolve().parent


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("owasp-security-suite")
    group.addoption(
        "--target",
        action="store",
        default=os.environ.get("OWASP_TARGET_CONFIG"),
        help="Path to the target YAML configuration file (e.g. targets/sample-project.yaml).",
    )
    group.addoption(
        "--tier-label",
        action="store",
        default="custom",
        help="Tier label recorded in generated reports (e.g. tier1, tier2, all).",
    )
    group.addoption(
        "--no-report",
        action="store_true",
        default=False,
        help="Disable generating timestamped report artifacts on session finish.",
    )


def pytest_configure(config: pytest.Config) -> None:
    configure_safe_logging()
    config._owasp_records = []  # type: ignore[attr-defined]
    config._owasp_target_config = None  # type: ignore[attr-defined]
    config._owasp_report_dir = None  # type: ignore[attr-defined]


@pytest.fixture(scope="session")
def target_config(request: pytest.FixtureRequest) -> TargetConfig:
    """Load and validate the target YAML configuration using Pydantic."""
    target_opt = request.config.getoption("--target")
    if not target_opt:
        raise pytest.UsageError(
            "Missing --target configuration. Pass '--target targets/<project>.yaml' "
            "or run via 'python run_suite.py --target targets/<project>.yaml --tier 1'."
        )

    target_path = Path(str(target_opt))
    if not target_path.is_absolute():
        target_path = (SUITE_ROOT / target_path).resolve()

    loaded = load_target_config(target_path)
    request.config._owasp_target_config = loaded  # type: ignore[attr-defined]
    return loaded


@pytest.fixture(scope="session")
def seeded_lab_context(target_config: TargetConfig) -> dict[str, str]:
    """Auto-seed local lab accounts (e.g., Juice Shop) and inject dynamic IDs into BOLA targets."""
    if target_config.auto_seed != "juice_shop":
        return {}

    from scripts.seed_juice_shop import seed_juice_shop

    seeded = seed_juice_shop(target_config)
    for item in target_config.security_checks.tier1.bola_idor_resources:
        for placeholder, value in seeded.items():
            token = "{" + placeholder + "}"
            item.resource_id_a = item.resource_id_a.replace(token, value)
            item.endpoint_template = item.endpoint_template.replace(token, value)
    return seeded


@pytest.fixture(scope="session")
def auth_adapter(
    target_config: TargetConfig,
    seeded_lab_context: dict[str, str],
) -> BaseAuthAdapter:
    """Instantiate the configured authentication adapter for persona logins."""
    return get_auth_adapter(target_config)


@pytest.fixture(scope="session")
def discovery_result(target_config: TargetConfig) -> DiscoveryResult:
    """Discover API routes via OpenAPI/Swagger with Postman fallback."""
    loader = OpenAPILoader(target_config, base_dir=SUITE_ROOT)
    return loader.discover()


@pytest.fixture(scope="function")
def http_client(target_config: TargetConfig) -> Iterator[httpx.Client]:
    """Provide a fresh non-sticky httpx.Client per test so cookies/headers do not leak across checks."""
    with httpx.Client(
        timeout=target_config.timeouts.http_timeout_seconds,
        follow_redirects=False,
    ) as client:
        yield client


def _extract_markers(item: pytest.Item) -> tuple[str, str, str]:
    tier = "general"
    if item.get_closest_marker("tier1"):
        tier = "tier1_baseline"
    elif item.get_closest_marker("tier2"):
        tier = "tier2_advanced"

    owasp_marker = item.get_closest_marker("owasp")
    if owasp_marker and len(owasp_marker.args) >= 2:
        owasp_id = str(owasp_marker.args[0])
        owasp_name = str(owasp_marker.args[1])
    elif owasp_marker and len(owasp_marker.args) == 1:
        owasp_id = str(owasp_marker.args[0])
        owasp_name = "Security Verification"
    else:
        owasp_id = "GENERAL"
        owasp_name = "General Security"

    return tier, owasp_id, owasp_name


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]):
    outcome = yield
    report = outcome.get_result()

    record_needed = False
    mapped_outcome = report.outcome
    if report.when == "call":
        record_needed = True
    elif report.when == "setup" and report.outcome in {"failed", "skipped"}:
        record_needed = True
        if report.outcome == "failed":
            mapped_outcome = "error"

    if not record_needed:
        return

    tier, owasp_id, owasp_name = _extract_markers(item)
    details = ""
    message = ""

    if mapped_outcome in {"failed", "error"}:
        details = global_redactor.redact_text(report.longreprtext or "")
        first_lines = [line.strip() for line in details.splitlines() if line.strip()]
        message = first_lines[-1] if first_lines else "Verification failed."
    elif mapped_outcome == "skipped":
        if isinstance(report.longrepr, tuple) and len(report.longrepr) >= 3:
            message = global_redactor.redact_text(str(report.longrepr[2]))
        else:
            message = global_redactor.redact_text(str(report.longrepr or "Skipped."))

    records: list[TestCaseRecord] = item.config._owasp_records  # type: ignore[attr-defined]
    records.append(
        TestCaseRecord(
            nodeid=report.nodeid,
            test_name=item.name,
            tier=tier,
            owasp_id=owasp_id,
            owasp_name=owasp_name,
            outcome=mapped_outcome,
            duration_s=float(report.duration),
            message=message,
            details=details,
        )
    )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if getattr(session.config.option, "collectonly", False):
        return
    if getattr(session.config.option, "no_report", False):
        return

    records: list[TestCaseRecord] = getattr(session.config, "_owasp_records", [])
    if not records:
        return

    config: TargetConfig | None = getattr(session.config, "_owasp_target_config", None)
    if config is None:
        target_opt = session.config.getoption("--target")
        if target_opt:
            try:
                p = Path(str(target_opt))
                if not p.is_absolute():
                    p = (SUITE_ROOT / p).resolve()
                config = load_target_config(p)
            except Exception:
                config = None

    tier_label = str(session.config.getoption("--tier-label") or "custom")
    generator = ReportGenerator(SUITE_ROOT)
    report_dir = generator.generate(
        config=config,
        records=records,
        tier_label=tier_label,
    )
    session.config._owasp_report_dir = report_dir  # type: ignore[attr-defined]


def pytest_terminal_summary(terminalreporter, exitstatus: int, config: pytest.Config) -> None:
    report_dir = getattr(config, "_owasp_report_dir", None)
    if report_dir:
        terminalreporter.section("OWASP Security Suite Reports")
        terminalreporter.write_line(f"Report directory : {report_dir}")
        terminalreporter.write_line(f"Summary report   : {report_dir / 'summary.md'}")
        terminalreporter.write_line(f"JSON results     : {report_dir / 'results.json'}")
        terminalreporter.write_line(f"Manual checklist : {report_dir / 'manual_checklist.md'}")
        terminalreporter.write_line(f"Findings folder  : {report_dir / 'findings'}")
