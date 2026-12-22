# Privacy Policy

Effective date: December 22, 2026.
Cordon is designed for healthcare, fintech, and regulated software teams that require strict data minimization inside Atlassian Cloud.

## Zero raw PHI, PCI, or secret storage

Cordon does not store raw Protected Health Information (PHI), raw Social Security Numbers, raw Medical Record Numbers, raw credit card numbers, or raw API secrets in Forge SQL, Forge Key-Value Storage, browser storage, or application logs.

When Cordon inspects a Jira issue, Jira comment, or linked Confluence page, it stores only non-sensitive compliance metadata:

| Stored artifact | Purpose | Contains raw PHI, PCI, or secrets? |
| :--- | :--- | :--- |
| Issue key, project key, framework (`HIPAA`, `PCI`, `ISO27001`, `GDPR`) | Enforce workflow gates and populate the compliance queue | No |
| Finding category (`SSN`, `MRN`, `PAN`), field location, masked preview | Help ticket owners locate and redact findings safely | No |
| Salted one-way `HMAC-SHA256` digest (`token_hmac`) | Detect cross-surface spread across linked Jira and Confluence items | No |
| Hash-chained audit ledger (`actor_account_id`, `actor_type`, `action`, `timestamp`, `prev_hash`, `entry_hash`) | Preserve tamper-evident compliance history beyond Jira's 180-day log limit | No |
| Project policy settings (enabled frameworks, MCP mode, strict gate flag) | Apply admin-configured enforcement rules | No |

The per-tenant HMAC salt used to generate `token_hmac` values is stored inside Atlassian Forge encrypted secret storage (`kvs.setSecret()`) and is never included in UI responses, logs, or audit exports.

## Zero outbound network egress (Runs on Atlassian)

Cordon runs entirely on Atlassian Forge compute and storage.
Its Forge manifest declares zero `permissions.external` fetch domains and zero `webtrigger` endpoints.
Cordon never sends Jira issues, Confluence pages, comments, attachments, user identities, or telemetry to any external third-party server or external AI model.
Because all data remains inside Atlassian-hosted Forge infrastructure, customer data inherits the customer's Atlassian Cloud data residency and security boundary.

## Permissions and user-scoped actions

Cordon uses user-scoped Atlassian API calls (`api.asUser()`) for interactive redactions, workflow context lookups, and Safe-Context MCP requests so Jira and Confluence permission checks are always respected.
Unverified binary attachments (such as screenshots and PDFs) are never sent outside Atlassian Cloud; Cordon records only attachment metadata (filename, MIME type, size) to display manual-review warnings.

## Data retention and deletion

Compliance metadata and hash-chained audit ledger entries remain inside the customer's Atlassian Forge SQL database to support multi-year HIPAA, ISO 27001, SOC 2, and PCI-DSS retention obligations.
Uninstalling Cordon from an Atlassian site triggers standard Atlassian Forge app storage lifecycle deletion according to Atlassian's Forge data retention schedule.
Administrators may export their full JSON audit packet before uninstalling if long-term offline archiving is required.

## Interactive browser playground

The standalone zero-install playground runs 100% client-side in your browser using synthetic test fixtures (`Jane Doe`, `MRN-884120`, test SSN `999-00-6789`, synthetic Luhn test card `4532-0151-1283-0366`).
It makes zero network requests and stores zero cookies or server-side analytics.

## Privacy inquiries

For privacy questions or security disclosures, see [SUPPORT.md](./SUPPORT.md).
