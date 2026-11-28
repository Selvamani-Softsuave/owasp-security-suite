# Tier 3 Manual Security Verification Checklist (OWASP Top 10:2025 & WSTG)

**Project:** `{{PROJECT_NAME}}`  
**Environment:** `{{ENVIRONMENT}}`  
**Verification Date:** `{{TIMESTAMP}}`  
**Reviewer:** ________________________  

> Complete all applicable manual verification checks prior to production release. Record evidence links or command outputs and redact all tokens, passwords, and API keys.

---

## 1. A03:2025 — Software Supply Chain Failures
Reference: OWASP WSTG-INFO / SCA / Dependency Hygiene

- [ ] **A03-01 (Dependency Vulnerability Audit):** Run `pip-audit` / `safety` (Python), `npm audit` / `pnpm audit` (Node.js), or equivalent SCA tooling against lockfiles. Confirm zero unresolved Critical/High CVEs.
- [ ] **A03-02 (Lockfile & Version Pinning):** Verify dependency lockfiles (`requirements.lock`, `package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`) are committed and versions are pinned cleanly without unvetted wildcard ranges.
- [ ] **A03-03 (SBOM & Provenance):** Verify a Software Bill of Materials (SBOM, e.g., CycloneDX or SPDX) is generated for release artifacts and third-party packages come from trusted registries.
- [ ] **A03-04 (CI/CD Pipeline Integrity):** Verify GitHub Actions / CI workflows pin third-party actions to commit SHAs, enforce branch protection, and isolate build secrets from pull request forks.
- [ ] **A03-05 (Container / Base Image Hardening):** Verify container base images are minimal, patched, pinned by digest/version, and run as non-root users.

**Notes / Evidence:**
- 

---

## 2. A06:2025 — Insecure Design (Business Logic & Abuse Cases)
Reference: OWASP WSTG-BUSL (Business Logic Testing)

- [ ] **A06-01 (Multi-Step Workflow Integrity):** Attempt to skip intermediate workflow steps (e.g., jumping directly to checkout confirmation, password reset completion, or approval endpoints) and verify server-side state machine enforcement.
- [ ] **A06-02 (Numeric & Boundary Validation):** Verify server-side rejection of negative quantities, zero/negative prices, integer overflow values, and manipulated client-side totals or discounts.
- [ ] **A06-03 (Privilege & Role Transition Flows):** Verify invitation, role-change, and tenant-onboarding flows cannot be abused to join unauthorized organizations or elevate privileges.
- [ ] **A06-04 (Resource Exhaustion / Abuse Prevention):** Verify expensive operations (file uploads, PDF exports, bulk imports, search queries, OTP/email sends) enforce quotas, size limits, and anti-automation controls.
- [ ] **A06-05 (Password Reset & MFA Recovery Flows):** Verify reset/OTP tokens are short-lived, single-use, high-entropy, rate-limited, and do not leak account existence via response timing or error messages.

**Notes / Evidence:**
- 

---

## 3. A08:2025 — Software or Data Integrity Failures
Reference: OWASP WSTG-CONF / WSTG-INPV / Deserialization & Integrity

- [ ] **A08-01 (Subresource Integrity - SRI):** Inspect HTML templates for external `<script>` and `<link rel="stylesheet">` CDN tags; confirm `integrity="sha384-..."` and `crossorigin="anonymous"` attributes are present (or external assets are self-hosted).
- [ ] **A08-02 (Unsafe Deserialization):** Confirm the backend does not deserialize untrusted input using `pickle`, `yaml.load` (unsafe loader), `eval`, or unsafe Java/PHP/Node object deserializers.
- [ ] **A08-03 (Webhook & Signed Payload Verification):** Verify incoming webhooks (payment, auth, third-party callbacks) validate cryptographic HMAC signatures and reject stale timestamps/replays.
- [ ] **A08-04 (CI/CD Artifact & Update Signing):** Verify release artifacts, migrations, and auto-update channels validate signatures/checksums prior to deployment.

**Notes / Evidence:**
- 

---

## 4. A09:2025 — Security Logging and Alerting Failures
Reference: OWASP WSTG-ERRH / Logging & Monitoring

- [ ] **A09-01 (Authentication & Access Denial Logging):** Trigger failed logins, invalid Bearer tokens, and 403 Forbidden access attempts; confirm structured security events are logged with timestamp, actor/IP, endpoint, and correlation ID.
- [ ] **A09-02 (Sensitive Data Redaction in Logs):** Inspect application and reverse-proxy logs to verify passwords, `Authorization` Bearer tokens, session cookies, API keys, and sensitive PII are masked/never logged.
- [ ] **A09-03 (Log Injection Prevention):** Submit CRLF/newline control sequences in username or header inputs; verify logs sanitize or JSON-encode user-controlled fields.
- [ ] **A09-04 (Alerting & Anomaly Detection):** Verify alerting rules exist for repeated auth failures, privilege escalation attempts, 5xx spikes, and unusual admin actions.

**Notes / Evidence:**
- 

---

## 5. API9:2023 — Improper Inventory Management
Reference: OWASP API Security Top 10 (API9)

- [ ] **API9-01 (API Version & Shadow Endpoint Audit):** Compare deployed routes against documented OpenAPI/Swagger specs; confirm no deprecated (`v0`/`v1` legacy), debug, or test endpoints remain exposed.
- [ ] **API9-02 (Swagger/Docs Exposure Policy):** Confirm `/docs`, `/redoc`, `/swagger-ui`, and `/openapi.json` exposure aligns with environment policy (disabled or authenticated in production/staging if sensitive).
- [ ] **API9-03 (Third-Party & Internal Integrations Inventory):** Verify all external APIs, webhooks, and microservices consumed by the application are documented with owner, auth mechanism, and data classification.

**Notes / Evidence:**
- 

---

## Sign-Off
- **Status:** `[ ] Approved`  `[ ] Approved with Findings`  `[ ] Blocked`
- **Reviewer Signature:** ________________________  
- **Date:** ________________________  
