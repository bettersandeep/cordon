# Cordon

Cordon is a zero-egress Atlassian Forge compliance guard for Jira, Jira Service Management, and Confluence.
It catches accidental PHI, cardholder data, and production secrets inside tickets before they block audits or leak into AI prompts.
Every scan, redaction, and audit record runs inside Atlassian Cloud with zero external network egress.

Judges: start with [JUDGES.md](JUDGES.md).
Legal and support: [PRIVACY.md](PRIVACY.md), [TERMS.md](TERMS.md), [SUPPORT.md](SUPPORT.md).

![Cordon Compliance Guard in Jira showing HIPAA/PCI findings, live 24h/72h/60d breach clocks, and local WASM attachment redactor](docs/screenshots/cordon-compliance-guard.png)

## Why teams use Cordon

Healthcare, banking, and regulated SaaS teams run daily operations in Jira and Confluence even after signing an Atlassian HIPAA BAA or running PCI-DSS and SOC 2 programs.
Four operational problems still happen every week:

- Support reps and clinicians paste a patient name, DOB, MRN, SSN, credit card number, or API key into a Jira description or comment.
- Security admins turn off Atlassian Rovo and external MCP coding agents across regulated projects because one unredacted issue can expose PHI to an AI prompt.
- One leaked MRN or secret in a support ticket gets copied into linked engineering issues and Confluence triage notes while single-ticket scanners miss the spread.
- Native Jira Cloud audit logs roll off after 180 days, and external auditors cannot easily prove whether a compliance action came from a verified human or an automated script.

## Core capabilities

### 1. Deterministic four-framework detection

Cordon runs deterministic pattern and checksum detectors locally inside Forge with zero third-party API calls:

- **HIPAA 18 Safe Harbor:** Social Security Numbers, Medical Record Numbers (MRNs), Medicare Beneficiary Identifiers (MBIs), DEA numbers, dates tied to clinical context, patient contact details, street addresses, patient name context patterns, and ICD-10 diagnosis codes.
- **PCI-DSS:** Credit and debit card PANs verified with a Luhn checksum plus CVV context checks.
- **ISO 27001 and SOC 2 Secrets:** AWS access keys (`AKIA...`), GitHub and GitLab personal access tokens, Stripe keys, PEM private key headers, JWT tokens, and database connection strings.
- **GDPR:** IBAN numbers checked with mod-97 validation, EU national identifiers, and personal email plus phone combinations.

Cordon includes a false-positive guard that ignores Jira issue keys (`CLIN-142`), semantic versions (`v2.14.0`), git commit SHAs, ISO release dates (`2026-12-22`), non-Luhn build numbers, and RFC 1918 private IPs (`10.0.1.42`).

### 2. Native Jira workflow gate and 1-click Safe Harbor redaction

When unredacted findings are open on an issue, Cordon locks the `jira:workflowValidator` gate and updates the collapsed sidebar badge to show status such as `BLOCKED - 3 HIPAA`.
Issue owners can click **Redact now** inside the `Cordon Compliance Guard` issue panel to replace detected values with Safe Harbor tokens (`[PATIENT_1]`, `[MRN_1]`, `[SSN_REDACTED]`, `[PAN_REDACTED]`) using `api.asUser()`.
Redacting open findings unblocks workflow transitions and shows an amber reminder that Jira change history and Confluence page history may still retain prior revisions.

### 3. Safe-Context MCP firewall for Rovo and coding agents

Cordon exposes five `cordon-mcp` tools for Atlassian Rovo and external MCP clients such as Claude Code and Cursor:

- `scan-issue-compliance` inspects an issue and returns masked findings with zero raw PHI.
- `get-safe-context` returns either a HIPAA Safe Harbor de-identified envelope (`[PATIENT_1]`, `[MRN_1]`, `[YEAR_1982]`) or a `BLOCKED_UNREDACTED_PHI` refusal depending on project policy.
- `trace-leak-blast-radius` reports linked Jira issues and Confluence pages that share the same salted token digest.
- `verify-retention-ledger` verifies the SHA-256 hash chain and summarizes Human, Automation, and Rovo MCP actions.
- `list-noncompliant-issues` lists currently blocked issues across monitored projects.

### 4. Teamwork Graph cross-surface blast-radius tracing

Cordon never stores or queries raw PHI to track spread across products.
Instead, it computes a salted one-way `HMAC-SHA256` digest for each normalized finding using a tenant secret stored in Forge `kvs.setSecret()`.
It queries Teamwork Graph (and falls back transparently to Jira and Confluence REST links with an explicit `Degraded - REST Fallback` badge when Teamwork Graph is unavailable) to find linked issues and Confluence pages carrying the same digest.

### 5. Permanent Human-vs-Bot audit vault and Separation of Duties

Every detection, Safe Harbor redaction, false-positive waiver, policy edit, and MCP access decision is appended to a SHA-256 hash-chained `@forge/sql` ledger.
Each ledger row records `actorType` as `HUMAN`, `AUTOMATION`, or `ROVO_MCP` so auditors can verify accountability past Jira's 180-day log retention cap.
False-positive waivers enforce strict Separation of Duties so the user who pasted sensitive text cannot approve their own exception.
Privacy officers can download a self-contained JSON audit packet from the `Cordon Compliance Queue` global page and verify it offline with:

```bash
node scripts/verify-audit-packet.mjs cordon-audit-packet.json
```

## Zero-install interactive playground

You can test the full workflow in a browser without installing Forge on a live Jira site.
The standalone sandbox bundles the production React UI with an in-browser Forge bridge shim, live Safe-Context MCP tool drawer, and 3-step guided tour.

```bash
cd static/cordon-ui
npm install
npm run build:playground
```

The static build outputs `static/cordon-ui/dist-playground/index.html` for direct hosting at `/`.

## Honest security boundaries

No compliance app catches every human mistake, and Cordon documents six real boundaries openly:

1. Contextual free-text descriptions without structured identifiers (such as describing a patient by room and injury) are not caught by deterministic pattern matching.
2. Screenshots, photos, and scanned PDF attachments are not OCR-inspected in text rules, so Cordon flags them with an amber `Attachment unverified - review manually` notice.
3. Redacting current issue text via Jira REST does not erase prior entries in Jira issue change history or Confluence version history, so org admins must run their Atlassian purge SOP after a live breach.
4. Forge issue triggers execute asynchronously within 1 to 3 seconds after save, creating a brief window before automated scanning finishes.
5. External scripts holding raw Jira REST tokens or unrestricted Rovo Search access bypass `cordon-mcp` unless admins restrict those paths.
6. A compromised project admin can modify framework settings, so every policy edit writes an immutable `POLICY_CHANGED` record into the hash-chained ledger.

## Project structure

- `manifest.yml`: Forge modules, triggers, workflow validator, `rovo:mcp`, and zero-egress permissions.
- `src/`: Forge resolvers, deterministic detectors, Teamwork Graph blast-radius tracer, Safe-Context MCP handlers, and `@forge/sql` ledger logic.
- `static/cordon-ui/`: Native Atlassian Design System (ADS) React UI for the Issue Panel, Global Compliance Queue, and zero-install Interactive Playground.
- `benchmarks/`: 50-case synthetic accuracy and false-positive benchmark harness.
- `scripts/`: Offline SHA-256 audit packet verifier CLI.

## Documentation

- [JUDGES.md](./JUDGES.md): 60-second judging walkthrough, MCP admin toggle guide, and security boundaries.
- [PRIVACY.md](./PRIVACY.md): Zero-raw-PHI storage model and zero-egress architecture.
- [TERMS.md](./TERMS.md): Usage terms and compliance responsibility boundaries.
- [SUPPORT.md](./SUPPORT.md): Installation checklist, troubleshooting, and operational runbook.
