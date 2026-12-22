# Cordon - Codegeist 2026 Devpost Submission Draft

**Track:** Apps for Specialized Industries (Healthcare, FinTech, and Regulated SaaS)
**Tagline:** Zero-egress HIPAA, PCI-DSS, ISO 27001, and GDPR guard for Jira, Confluence, and Safe-Context Rovo MCP.

## Inspiration

Healthcare, clinical operations, banking, and regulated SaaS teams run their daily work in Jira, Jira Service Management, and Confluence.
Even after signing an Atlassian HIPAA BAA or running PCI-DSS and SOC 2 compliance programs, four failure modes show up every week across Jira communities and audit teams:

1. A support rep, clinician, or engineer accidentally pastes a patient's name, DOB, MRN, SSN, credit card PAN, or AWS key into a ticket description or comment.
2. Security teams disable Atlassian Rovo and external MCP coding agents like Claude Code across regulated projects because one unredacted ticket can leak PHI into an AI prompt.
3. One leaked MRN or secret in a support ticket gets copied into linked engineering bugs and Confluence post-mortems, and single-ticket scanners miss the spread.
4. Native Jira Cloud audit logs roll off after 180 days, leaving external auditors unable to verify multi-year compliance history or prove whether an action was executed by a human or a bot.

Most existing Marketplace DLP tools send ticket text to external SaaS servers, which creates a second compliance headache for healthcare and fintech security officers.
We built Cordon to solve all four problems 100% inside Atlassian Forge with zero outbound network egress.

## What it does

Cordon is a Runs on Atlassian Forge app with five integrated guardrails:

1. **Deterministic Four-Framework Detection (`HIPAA`, `PCI-DSS`, `ISO 27001 / SOC 2`, `GDPR`):**
   Cordon scans Jira issues and comments locally inside Forge for HIPAA 18 Safe Harbor identifiers (SSN, MRN, MBI, DEA, clinical DOB, patient name patterns, ICD-10), Luhn-validated credit card PANs, production secrets (AWS keys, GitHub/Stripe tokens, PEM headers, JWTs, DB URIs), and mod-97 GDPR IBANs.
   A dedicated false-positive guard ignores Jira issue keys (`CLIN-142`), semantic versions (`v2.14.0`), ISO release dates (`2026-12-22`), non-Luhn build IDs, RFC 1918 private IPs (`10.0.1.42`), and git commit SHAs so engineers are not spammed by false alerts.
2. **Native Jira Workflow Gate and 1-Click Safe Harbor Redaction:**
   Unredacted findings lock transitions through `jira:workflowValidator` and display `BLOCKED - 3 HIPAA` directly in the collapsed Jira sidebar via `jira:issueContext` dynamic properties.
   Ticket owners click **Redact now** once to replace findings in place with Safe Harbor tokens (`[PATIENT_1]`, `[MRN_1]`, `[SSN_REDACTED]`, `[PAN_REDACTED]`) via `api.asUser()`, unblocking their workflow while showing an honest amber reminder about Jira edit-history purge SOPs.
3. **Safe-Context MCP Firewall (`cordon-mcp`):**
   Cordon exposes five `rovo:mcp` tools (`scan-issue-compliance`, `get-safe-context`, `trace-leak-blast-radius`, `verify-retention-ledger`, `list-noncompliant-issues`).
   Admins choose between **De-identify (Safe Harbor)** mode, which lets Rovo and Claude Code keep working on regulated projects using `[PATIENT_1]` and `[MRN_1]` tokens with zero raw PHI, or **Block** mode, which refuses unredacted context with `BLOCKED_UNREDACTED_PHI`.
4. **Teamwork Graph Cross-Surface Blast-Radius Tracing:**
   Cordon hashes each detected token with a per-tenant secret stored in Forge `kvs.setSecret()` (`HMAC-SHA256`) and traces linked Jira issues and Confluence pages via Teamwork Graph (with transparent Jira/Confluence REST fallback and an explicit `TWG Live` vs `Degraded - REST Fallback` badge).
5. **Permanent Human-vs-Bot Audit Vault and Separation of Duties:**
   Every scan, redaction, waiver, policy change, and MCP access decision is written to `@forge/sql` in a SHA-256 hash chain with explicit `HUMAN`, `AUTOMATION`, and `ROVO_MCP` actor attribution and zero raw PHI stored.
   Strict Separation of Duties prevents a ticket author from waiving their own finding, and auditors can download a 1-click JSON audit packet and verify the hash chain offline with `node scripts/verify-audit-packet.mjs`.

## How we built it

- **Zero-Egress Forge Architecture:** Built entirely on Atlassian Forge with zero `permissions.external` entries and zero `webtrigger` endpoints so customer data stays inside Atlassian Cloud.
- **Native Atlassian Design System UI:** Built in React 19, TypeScript, and Vite 8 using authentic Jira Light ADS tokens (`#FFFFFF`, `#F7F8F9`, `#DFE1E6`, `#172B4D`, `#0C66E4`, semantic Jira lozenges, tabular monospace counts, and a flat hairline 4-column metric strip) with a bespoke geometric Cordon checkpoint mark.
- **Zero-Raw-PHI Storage Model:** Only masked previews, metadata, and one-way salted `HMAC-SHA256` digests are persisted in `@forge/sql`.
- **Zero-Install Interactive Playground:** Packaged the exact production React UI with an in-browser `@forge/bridge` shim, pure TypeScript FIPS 180-4 SHA-256 ledger verifier, 3-step Judge Tour Rail, and live 5-tool `Safe-Context MCP` drawer so judges can test the full workflow in 60 seconds without installing anything.

## Challenges we ran into

- **Balancing recall against developer noise:** Naive regexes flag 16-digit CI build IDs, release timestamps, and RFC 1918 internal IP addresses as compliance leaks, so we added Luhn validation, mod-97 IBAN validation, clinical context checks, and a 50-case synthetic benchmark with 25 clean engineering false-positive traps.
- **Designing cross-surface tracing without storing raw PHI:** Matching leaked identifiers across Jira and Confluence normally tempts apps to cache raw strings; using salted `HMAC-SHA256` digests keyed by `kvs.setSecret()` gave us exact cross-surface matching while keeping zero raw PHI in SQL or logs.
- **Being honest about platform compliance limits:** Jira REST redaction does not erase change history revisions, and text rules cannot read EHR screenshots; instead of hiding these gaps, we built explicit amber manual-review attachment banners, post-redaction history purge callouts, and an honest boundaries section directly into the product and docs.

## Accomplishments that we are proud of

- Delivered a genuinely Runs on Atlassian zero-egress compliance guard tailored to healthcare and fintech operations rather than a generic wrapper around an external LLM API.
- Made AI usable again on regulated Jira projects via deterministic Safe Harbor de-identification (`[PATIENT_1]`, `[MRN_1]`, `[YEAR_1982]`) inside `cordon-mcp`.
- Built an authentic Jira Light Atlassian Design System interface and a zero-install interactive playground where every compliance gate, Separation-of-Duties rule, MCP tool, and SHA-256 ledger check works live in the browser.

## What we learned

- Regulated teams do not want another dashboard full of raw alerts; they want one plain-English sentence, a 1-click Safe Harbor fix right on the ticket, and cryptographic proof for external auditors.
- Treating Separation of Duties, Human-vs-Bot attribution, and honest fallback states (`TWG Live` vs `Degraded - REST Fallback`) as first-class UI elements earns trust immediately with security and privacy officers.

## What is next for Cordon

- Add optional in-sandbox WASM OCR scanning for PNG and PDF attachments so EHR screenshots can be checked inside Forge with zero external egress.
- Add configurable project-level retention policies and scheduled compliance digest exports for HIPAA Privacy Officers and SOC 2 auditors.
- Expand deterministic detectors to cover country-specific healthcare identifiers across the UK (NHS numbers), Canada, and Australia.

## Built with

- Atlassian Forge (`jira:issuePanel`, `jira:globalPage`, `jira:workflowValidator`, `jira:issueContext`, `rovo:mcp`, `@forge/sql`, `@forge/kvs`, `@forge/bridge`)
- Teamwork Graph API with Jira and Confluence REST fallback
- React 19, TypeScript 7, Vite 8, Atlassian Design System (Jira Light tokens)
- Node.js deterministic detection engine and offline SHA-256 audit verifier CLI
