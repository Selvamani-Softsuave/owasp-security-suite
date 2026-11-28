# owasp-security-suite

A standalone, config-driven, reusable security verification test suite aligned with **OWASP Top 10:2025** and **OWASP WSTG**. Run the same suite against any web frontend and backend API by swapping a single target YAML configuration file — with zero hardcoded URLs or credentials in test code.

---

## Folder Structure

```text
owasp-security-suite/
├── adapters/
│   ├── base_auth.py              # Pluggable auth adapter base class & persona registry
│   └── jwt_login.py              # Bearer JWT / API key / cookie login adapter
├── discovery/
│   └── openapi_loader.py         # OpenAPI/Swagger auto-discovery + Postman JSON fallback
├── docs/
│   └── templates/
│       └── vuln-report.md        # Standardized vulnerability finding template
├── reporting/
│   └── generate_report.py        # Timestamped Markdown, JSON, checklist & VULN-XXX generator
├── suites/
│   ├── tier1_baseline/           # Fast automated baseline checks (A01, A02, A04, A07, A10)
│   ├── tier2_advanced/           # Deeper pre-release checks (Rate Limit, CSRF, Mass Assignment, Concurrency)
│   └── tier3_manual/
│       └── wstg_checklist.md     # Manual verification checklist (A03, A06, A08, A09, API9)
├── targets/
│   ├── _template.yaml            # Reusable onboarding template
│   └── sample-project.yaml       # Example local project configuration
├── utils/
│   ├── http_helpers.py
│   └── redaction.py              # Automatic secret redaction for logs and reports
├── conftest.py                   # Pydantic config loading, fixtures, and reporting hooks
├── config_models.py              # Strict Pydantic v2 target YAML schema & validation
├── pytest.ini                    # Pytest markers and paths
├── requirements.txt
└── run_suite.py                  # CLI wrapper (--target, --tier 1|2|all)
```

---

## Setup (Python 3.14)

Run from inside `owasp-security-suite/`:

```powershell
# 1. Create and activate Python 3.14 virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install Playwright Chromium browser
playwright install chromium

# 4. Verify test discovery (dry-run)
pytest --collect-only
```

On macOS/Linux:

```bash
python3.14 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
pytest --collect-only
```

---

## Onboarding a New Project

1. Copy the template config:
   ```powershell
   copy targets\_template.yaml targets\my-project.yaml
   ```
2. Update `project_name`, `environment` (`local`, `dev`, `qa`, or `staging`), and `base_urls` (`frontend` and `api`).
3. Configure `auth` and `personas` (`user_a`, `user_b`, `admin`). Use environment variable interpolation (`${MY_APP_USER_A_PASS}`) so secrets are never committed to YAML files.
4. Configure `discovery`:
   - Point `openapi_url` to your API's `/openapi.json` (or Swagger JSON URL), **or**
   - Provide `postman_collection_path` as a fallback Postman Collection JSON export, **or**
   - List `fallback_endpoints` manually.
   - Define `public_paths`, `excluded_paths`, and `admin_paths`.
5. Populate `security_checks.tier1` (e.g., `bola_idor_resources`, `allowed_cors_origins`) and `security_checks.tier2` (`rate_limited_endpoints`, `csrf_endpoints`, `mass_assignment_endpoints`, `concurrency_endpoints`).

---

## Running the Suite

Start your local or staging web app and API first, then run:

```powershell
# Tier 1: Fast baseline OWASP Top 10:2025 checks
python run_suite.py --target targets/my-project.yaml --tier 1

# Tier 2: Advanced pre-release verification checks
python run_suite.py --target targets/my-project.yaml --tier 2

# All automated tiers (Tier 1 + Tier 2)
python run_suite.py --target targets/my-project.yaml --tier all

# Dry-run with target validation
python run_suite.py --target targets/my-project.yaml --tier all --collect-only
```

You can also pass extra `pytest` flags (such as `-k test_cors`) directly after `--tier`:

```powershell
python run_suite.py --target targets/my-project.yaml --tier 1 -k test_a02_headers
```

---

## Quickstart: Testing Against Local OWASP Juice Shop

You can validate `owasp-security-suite` end-to-end against a local [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) container using [docker-compose.lab.yml](docker-compose.lab.yml) and [targets/juice-shop.yaml](targets/juice-shop.yaml):

```powershell
# 1. Start the local OWASP Juice Shop lab container (port 3000)
docker compose -f docker-compose.lab.yml up -d --wait

# 2. (Optional) Verify pytest collection without running checks
.\.venv\Scripts\pytest.exe --collect-only --target=targets/juice-shop.yaml

# 3. (Optional) Pre-seed user_a@test.local and user_b@test.local manually
#    (Note: running Tier 1 against targets/juice-shop.yaml also auto-seeds them via fixture)
.\.venv\Scripts\python.exe scripts/seed_juice_shop.py --target targets/juice-shop.yaml

# 4. Run Tier 1 baseline security verification against Juice Shop
.\.venv\Scripts\python.exe run_suite.py --target targets/juice-shop.yaml --tier 1
```

Because OWASP Juice Shop is intentionally vulnerable, several Tier 1 checks will intentionally fail and generate pre-filled findings (`VULN-XXX.md`) under `reports/juice-shop/<timestamp>/`. Inspect `reports/juice-shop/<timestamp>/summary.md`, `results.json`, and `findings/`.

To stop the lab container when finished:

```powershell
docker compose -f docker-compose.lab.yml down
```

---

## Generated Reports

Every test run writes a timestamped report directory under `reports/<project-name>/<YYYYMMDD_HHMMSS>/`:

- `summary.md` — Pass/Fail/Skipped matrix grouped by OWASP category ID.
- `results.json` — Machine-readable test execution results.
- `manual_checklist.md` — Pre-populated copy of `suites/tier3_manual/wstg_checklist.md` for manual sign-off.
- `findings/VULN-XXX.md` — Auto-generated finding stubs (from `docs/templates/vuln-report.md`) for every failed test, with Bearer tokens, passwords, and API keys automatically redacted.
