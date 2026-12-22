---
name: cordon-safe-context
description: Fetch HIPAA Safe Harbor de-identified Jira issue context, scan compliance risk, trace cross-surface HMAC leak spread, and verify the SHA-256 audit ledger through cordon-mcp without exposing raw PHI, PCI cardholder data, or API secrets to AI prompts.
---

# Cordon Safe-Context Skill

Use this skill whenever an AI assistant (Atlassian Rovo, Claude Code, Cursor, or Codex) reads, triages, debugs, or summarizes Jira issues or Confluence notes in regulated projects (HIPAA, PCI-DSS, ISO 27001, SOC 2, GDPR).

## Mandatory Safety Rules

1. **Always route regulated Jira reads through `cordon-mcp`:**
   - Call `get-safe-context` with `{ "issueKey": "<KEY>" }` before summarizing an issue, proposing a fix, or writing code.
   - Never ask the user to copy-paste raw SSNs, Medical Record Numbers (MRNs), Medicare IDs (MBIs), credit card PANs, CVVs, IBANs, or API keys into chat.
2. **Preserve Safe Harbor tokens verbatim:**
   - When `get-safe-context` returns Safe Harbor placeholders (`[PATIENT_1]`, `[MRN_1]`, `[YEAR_1982]`, `[SSN_REDACTED]`, `[PAN_REDACTED]`, `[SECRET_AWS_REDACTED]`, `[IBAN_REDACTED]`), keep those exact placeholders in your analysis, PR descriptions, commit messages, and test fixtures.
   - Never attempt to guess, infer, or reconstruct original redacted values.
3. **Respect strict `BLOCKED_UNREDACTED_PHI` refusals:**
   - If `get-safe-context` returns `status: "BLOCKED"` with `errorCode: "BLOCKED_UNREDACTED_PHI"`, stop attempting to read the raw ticket.
   - Instruct the ticket owner to open the **Cordon Compliance Guard** panel on the Jira issue and click **Redact now** (1-click Safe Harbor redaction), then retry `get-safe-context`.
4. **Never inspect unverified binary attachments blindly:**
   - If `unverifiedAttachmentWarning` is present, inform the user that screenshots or scanned PDFs were excluded from AI context and require manual human review.

## Available `cordon-mcp` Tools

| Tool | Purpose | Key Inputs |
| :--- | :--- | :--- |
| `get-safe-context` | Fetch Safe Harbor de-identified issue context or enforce strict Block policy. | `issueKey` (required), `modeOverride` (`deidentify` or `block`, optional) |
| `scan-issue-compliance` | Inspect open HIPAA, PCI-DSS, ISO 27001, and GDPR findings with masked previews only. | `issueKey` (required) |
| `trace-leak-blast-radius` | Find linked Jira issues and Confluence pages sharing the same salted HMAC-SHA256 digest. | `issueKey` (required) |
| `verify-retention-ledger` | Verify SHA-256 hash-chain integrity and Human vs Automation vs Rovo MCP counts. | `issueKey` (optional) |
| `list-noncompliant-issues` | List blocked Jira issues across monitored projects without returning raw PHI. | `projectKey` (optional), `framework` (optional) |

## Recommended Workflow for Coding and Triage Agents

1. Call `get-safe-context` for the target `issueKey`.
2. If the response indicates unredacted findings or `BLOCKED_UNREDACTED_PHI`, call `scan-issue-compliance` and `trace-leak-blast-radius` so the user sees which frameworks fired and whether linked Jira issues or Confluence pages share the same token digest.
3. For security reviews or external auditor questions, call `list-noncompliant-issues` and `verify-retention-ledger`, and remind the privacy officer they can export a JSON audit packet from **Cordon Compliance Queue** and verify it offline with:
   ```bash
   node scripts/verify-audit-packet.mjs cordon-audit-packet.json
   ```
