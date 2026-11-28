"""CLI wrapper for executing OWASP Security Suite tiers against a target config."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from config_models import load_target_config
from utils.redaction import configure_safe_logging

SUITE_ROOT = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_suite.py",
        description="Run OWASP Top 10:2025 automated security verification tiers against a target YAML config.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to target YAML config (e.g., targets/sample-project.yaml).",
    )
    parser.add_argument(
        "--tier",
        required=True,
        choices=["1", "2", "all"],
        help="Security suite tier to execute: 1 (baseline), 2 (advanced), or all (tier 1 + tier 2).",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="Validate target config and collect matching tests without executing HTTP/browser checks.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose pytest output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logger = configure_safe_logging()
    parser = build_parser()
    args, unknown_args = parser.parse_known_args(argv)

    target_path = Path(args.target)
    if not target_path.is_absolute():
        target_path = (Path.cwd() / target_path).resolve()
        if not target_path.exists():
            target_path = (SUITE_ROOT / args.target).resolve()

    try:
        config = load_target_config(target_path)
    except (FileNotFoundError, ValueError) as exc:
        logger.error("Target configuration validation failed:\n%s", exc)
        return 2

    logger.info(
        "Validated target '%s' (environment=%s, api=%s, frontend=%s)",
        config.project_name,
        config.environment,
        config.base_urls.api,
        config.base_urls.frontend,
    )

    marker_expr = {
        "1": "tier1",
        "2": "tier2",
        "all": "tier1 or tier2",
    }[args.tier]

    tier_label = {
        "1": "tier1",
        "2": "tier2",
        "all": "all",
    }[args.tier]

    cmd: list[str] = [
        sys.executable,
        "-m",
        "pytest",
        "-m",
        marker_expr,
        "--target",
        str(target_path),
        "--tier-label",
        tier_label,
    ]
    if args.collect_only:
        cmd.append("--collect-only")
    if args.verbose:
        cmd.append("-vv")
    if unknown_args:
        cmd.extend(unknown_args)

    completed = subprocess.run(cmd, cwd=SUITE_ROOT)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
