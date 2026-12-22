# Support and Operational Runbook

This guide covers setup steps, common troubleshooting checks, and support channels for teams operating Cordon in Jira Cloud and Confluence Cloud.

## Initial setup checklist

1. Install Cordon on your target Jira Cloud site via Atlassian Forge or Atlassian Marketplace.
2. Open **Apps -> Cordon Compliance Queue** in Jira to choose enabled compliance frameworks (`HIPAA`, `PCI`, `ISO27001`, `GDPR`) and select the `cordon-mcp` mode (`De-identify` or `Block`).
3. Edit the Jira workflow for each regulated project and add the **Cordon Compliance Gate** workflow validator to protected transitions such as `Triage -> In Progress` and `Review -> Done`.
4. If your team uses Atlassian Rovo or external MCP coding agents (Claude Code, Cursor), verify that Forge MCP servers are enabled in Atlassian Administration AI and Rovo MCP settings.
5. Open a test issue, expand the `Cordon Compliance Guard` issue panel, and click **Seed clinical demo** to confirm detection, workflow blocking, spread tracing, and 1-click redaction end to end.

## Common troubleshooting

### Workflow transitions are not blocked when findings are open

Confirm that the **Cordon Compliance Gate** validator is attached to the active workflow transition in Jira Project Settings and that the workflow draft has been published.
Check `Cordon Compliance Queue` to verify that **Enforce fail-closed workflow validator** is enabled and that the relevant framework (`HIPAA`, `PCI`, `ISO27001`, `GDPR`) is checked.

### External AI clients cannot discover `cordon-mcp`

Forge `rovo:mcp` tools require organization-level MCP enablement inside Atlassian Administration.
Confirm that a site or org admin has allowed Forge MCP servers for your Atlassian site and that the signed-in user has Jira Browse permission on the target issue.

### Cross-surface spread card shows `Degraded - REST Fallback`

When Atlassian Teamwork Graph is unavailable or unindexed for a linked item, Cordon automatically falls back to Jira issue links and Confluence REST traversal using the same salted `HMAC-SHA256` digest check.
No raw PHI leaves Atlassian Cloud in either mode, and clicking **Trace spread** retries Teamwork Graph on demand.

### Self-waiver button is disabled

Cordon enforces strict Separation of Duties so the user who authored or pasted regulated content cannot approve their own false-positive exception.
Ask a separate Privacy Officer or compliance reviewer to inspect the issue and record a documented waiver, or click **Redact now** to scrub the text directly.

### Jira change history still shows pre-redaction text after clicking `Redact now`

Jira REST API updates replace current description and comment values, while Jira's native audit and issue history retains prior field revisions by design.
If a real patient identifier or live card number was pasted, follow your organization's Atlassian org-admin history purge SOP and log a zero-PHI triage ticket via **Open breach triage task**.

## Verifying exported audit packets offline

Auditors can download a JSON audit packet from **Cordon Compliance Queue -> Download JSON Audit Packet** and verify hash-chain integrity offline with Node.js:

```bash
node scripts/verify-audit-packet.mjs cordon-audit-packet.json
```

The verifier recomputes every SHA-256 link from genesis to tip, confirms `HUMAN`, `AUTOMATION`, and `ROVO_MCP` actor counts, and checks that zero raw SSN, MRN, or PAN strings appear in the file.

## Contact and issue reporting

- **Bug reports and feature requests:** Open an issue in the Cordon project repository with your Jira module name (`Issue Panel`, `Global Queue`, `Workflow Validator`, or `cordon-mcp`), expected behavior, and sanitized steps to reproduce.
- **Security disclosures:** Never paste real PHI, cardholder data, or live credentials into a public issue; describe the behavior using synthetic test fixtures only.
- **Target response window:** Maintainers review bug reports within 2 business days and security reports within 24 hours.
