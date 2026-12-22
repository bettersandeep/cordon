# Terms of Service

Effective date: December 22, 2026.
These terms govern your use of Cordon ("the App"), an Atlassian Forge compliance guard for Jira, Jira Service Management, and Confluence.

## 1. Scope of service

Cordon provides deterministic pattern detection, workflow transition gating, Safe Harbor text redaction, Safe-Context MCP filtering, cross-surface digest matching, and hash-chained audit logging inside Atlassian Forge.
You are responsible for configuring project policies, attaching workflow validators to regulated Jira workflows, and managing Atlassian Administration MCP permissions on your site.

## 2. Not legal advice or a substitute for regulatory programs

Cordon is an operational engineering safeguard and does not constitute legal, regulatory, HIPAA, PCI-DSS, ISO 27001, SOC 2, or GDPR compliance certification or legal advice.
Using Cordon does not replace signing an Atlassian Business Associate Agreement (BAA), maintaining organizational privacy procedures, or fulfilling mandatory breach notification duties under applicable law.

## 3. Documented technical boundaries

By installing or operating Cordon, you acknowledge the documented operational limits listed in [README.md](./README.md) and [JUDGES.md](./JUDGES.md):

- Deterministic detection rules do not catch purely contextual free-text PHI lacking structured identifiers.
- Binary images, screenshots, and scanned PDFs are flagged for manual human verification rather than automatically redacted.
- Redacting current issue text via Jira REST removes active field text but does not automatically erase prior revisions stored in Jira issue change history or Confluence page version history; org admins must follow Atlassian's purge procedures after a live exposure.
- Forge update triggers run asynchronously (typically 1 to 3 seconds after save), and direct raw Jira REST tokens bypass `cordon-mcp` unless restricted by your organization.

## 4. Data ownership and zero egress

You retain 100% ownership of all Jira, Confluence, and compliance ledger data stored inside your Atlassian Cloud instance.
Cordon declares zero external network egress permissions and operates solely within the Atlassian Forge platform.

## 5. Acceptable use

You agree not to use the App to violate applicable laws, circumvent Atlassian platform security controls, or attempt unauthorized access to another tenant's Atlassian Cloud site.
The standalone browser playground uses synthetic test fixtures only and must not be used to paste real patient, payment, or production credential data.

## 6. Warranty disclaimer and liability

The App is provided on an "as is" and "as available" basis without warranties of any kind, whether express, implied, or statutory, including merchantability, fitness for a particular purpose, or non-infringement.
To the maximum extent permitted by law, the Cordon maintainers are not liable for indirect, incidental, consequential, or special damages, regulatory fines, or data loss arising from use of or inability to use the App.

## 7. Updates and termination

We may update these terms to reflect new Forge platform requirements or feature changes.
You may stop using the App at any time by uninstalling it from Atlassian Administration.

## 8. Contact

For questions about these terms, see [SUPPORT.md](./SUPPORT.md).
