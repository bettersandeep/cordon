# Judges Walkthrough (60 Seconds)

This guide shows how to verify Cordon's detection, workflow blocking, Safe-Context MCP firewall, cross-surface spread tracing, and hash-chained audit vault in one minute.
You can run the full walkthrough in the zero-install browser playground or on a live Jira Cloud site.

## Option A: Zero-install interactive playground (recommended for fast review)

Open the hosted playground URL (built from `static/cordon-ui/dist-playground/index.html`).
Use the slim dark-slate tour rail at the top of the screen:

1. **Step 1 (0:00 - 0:20) - Click `1. Inspect HIPAA/PCI Leak`:**
   Inspect `CLIN-142` inside the native Atlassian Design System Issue Panel.
   Confirm the gate lozenge reads `BLOCKED - 3 HIPAA (+1)`, the findings table displays masked previews only (zero raw PHI), the amber banner flags `ehr-intake-screenshot-0412.png` for manual review, and the Teamwork Graph card reveals spread to Confluence `CONF-8821` and Jira `ENG-319` via salted HMAC digests.
   Notice that the Separation-of-Duties panel blocks self-waiver while acting as `Jordan Patel (Author)`.
2. **Step 2 (0:20 - 0:40) - Click `2. Test Safe-Context MCP`:**
   The light-surface right-hand `Safe-Context MCP` drawer runs `get-safe-context` live on `CLIN-142`.
   Verify that Rovo and external coding agents receive `[PATIENT_1]`, `[YEAR_1982]`, `[MRN_1]`, `[SSN_REDACTED]`, and `[PAN_REDACTED]` with zero raw PHI.
   Switch the drawer policy toggle from `De-identify` to `Block` and invoke `get-safe-context` again to see `BLOCKED_UNREDACTED_PHI` fire and append a `ROVO_MCP` row to the audit ledger.
   Try the other four MCP tools (`scan-issue-compliance`, `trace-leak-blast-radius`, `verify-retention-ledger`, `list-noncompliant-issues`) to verify live state updates.
3. **Step 3 (0:40 - 1:00) - Click `3. 1-Click Safe Harbor Redact`:**
   Cordon replaces open findings with Safe Harbor tokens, switches the gate badge to `CLEAN`, surfaces the amber Jira-history purge warning, and appends a `HUMAN` `REDACTED` row with a recomputed SHA-256 hash.
   Switch to `Global Compliance Queue` in the sub-navigation bar to view the 4-column hairline metric strip, inspect `PLAT-91` (clean engineering false-positive control), and click **Export JSON Audit Packet**.

Click **Reset** on the tour rail at any time to restore the initial unredacted clinical scenario.

## Option B: Live Jira Cloud verification

1. Open any Jira issue in a Cordon-enabled project and expand the `Cordon Compliance Guard` issue panel.
2. Click **Seed clinical demo** to create a synthetic HIPAA/PCI clinical support ticket, a linked Confluence triage note, and a clean engineering control ticket.
3. Attempt to transition the leaked ticket across a guarded workflow transition to verify that `jira:workflowValidator` blocks movement while findings remain open.
4. Click **Trace spread** to verify cross-surface digest matching across linked Jira issues and Confluence pages (observing `TWG Live` or `Degraded - REST Fallback`).
5. Click **Redact now** to scrub current issue text with Safe Harbor tokens and unblock the workflow transition.
6. Open `Cordon Compliance Queue` from Jira Apps, export the JSON audit packet, and verify the SHA-256 hash chain offline:

```bash
node scripts/verify-audit-packet.mjs cordon-audit-packet.json
```

## Important callout: Atlassian Admin MCP toggle for live sites

On live Atlassian Cloud sites, Forge `rovo:mcp` endpoints are governed by organization-level AI and MCP controls.
Before invoking `cordon-mcp` from Rovo Chat, Claude Code, or Cursor against a live Jira site, a site or org admin must enable the Forge MCP server under Atlassian Administration AI and Rovo MCP settings for the target site.
If that org-level MCP toggle is off, Atlassian Cloud blocks external MCP tool discovery before requests reach Cordon.
The zero-install playground executes the exact same five `cordon-mcp` contracts locally in the browser so judges can verify Safe Harbor de-identification and strict Block mode even without org-admin MCP permissions.

## Empirical verification commands (local repository)

Judges reviewing the repository can run the automated test suite and 50-case benchmark directly:

```bash
npm test
node benchmarks/run-benchmark.mjs
```

The benchmark evaluates 25 synthetic regulated leak cases and 25 clean engineering false-positive traps (Jira keys, release dates, semver tags, non-Luhn build IDs, RFC 1918 IPs, and git SHAs) and asserts zero raw PHI persistence across all stored rows.

## Honest bypass boundaries

Cordon is intentionally transparent about what deterministic zero-egress scanning cannot guarantee on its own:

1. **Contextual free-text PHI:** Narrative text without structured identifiers (for example, describing a patient's room and injury without a name, MRN, or SSN) is outside deterministic pattern rules because Cordon refuses to send raw ticket text to external LLMs.
2. **Images and scanned PDFs:** Flat screenshots and binary PDF attachments are not OCR-scanned in text rules; Cordon surfaces an amber manual-review warning on affected issues.
3. **Jira and Confluence edit history:** Redacting current fields via REST does not automatically purge prior revisions in Jira change history or Confluence version history; Cordon displays an amber purge reminder after redaction.
4. **Asynchronous trigger window:** Jira issue update triggers run asynchronously (typically 1 to 3 seconds after save), during which a user with Browse permission could read unredacted text.
5. **Direct Jira REST and native Rovo Search:** If an org leaves unrestricted Jira API tokens or unguarded Rovo Search indexing enabled on HIPAA projects, clients can read issues without routing through `cordon-mcp`.
6. **Compromised project admin:** A malicious project admin could disable detectors or remove workflow validators; Cordon logs every policy change as an immutable `POLICY_CHANGED` row in the hash-chained audit ledger.
