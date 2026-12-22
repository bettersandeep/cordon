# Cordon: Product, Security, and Architecture Plan

**Track:** Apps for Specialized Industries (Healthcare, FinTech, and Regulated SaaS) - Codegeist 2026.
**Status:** Design proposal awaiting Sandeep's approval before implementation.
**Decision Ownership:** All architectural choices below are marked as **Proposal (Agent)** unless explicitly approved by **User (Sandeep)**.

---

## 1. What Cordon Is Solving

Healthcare, clinical, banking, and regulated SaaS teams run daily operations in Jira, Jira Service Management (JSM), and Confluence.
Even when an organization signs Atlassian's HIPAA BAA or runs SOC 2 / ISO 27001 / PCI-DSS programs, four real failures happen every week (verified on `r/jira`, `r/InternalAudit`, and Atlassian Community):

1. **Accidental PHI, PCI, and Secret Leaks in Tickets:** A support rep, nurse, or engineer pastes a patient name + DOB + MRN + SSN, a credit card PAN, or a production API key into a Jira description, comment, or Confluence page.
2. **AI and Rovo Forced Off:** Admins disable Atlassian Rovo and external MCP coding agents (Claude Code, Cursor) across regulated projects because one unredacted ticket can leak PHI or cardholder data into an AI prompt.
3. **Cross-Surface Spread:** One leaked MRN or account number in a JSM support ticket gets copied into linked Jira engineering bugs and Confluence post-mortems. Existing Marketplace DLP scanners inspect one ticket in isolation and miss the spread.
4. **180-Day Audit Blind Spot and Human-vs-Bot Confusion:** Native Jira Cloud audit logs expire after 180 days, and auditors cannot easily prove whether a compliance action was executed by a verified human or an automated script/AI agent.

---

## 2. How Cordon Solves It

**Decision [Proposal (Agent)]:** Build `Cordon` as a **100% Zero-Egress, Runs on Atlassian** Forge app (zero `permissions.external`, zero `webtrigger`, zero third-party DLP servers). No raw PHI, PCI, or secret ever leaves Atlassian Cloud.

```mermaid
flowchart LR
    U["User edits Jira issue / comment"] --> T["Forge Trigger (avi:jira:updated:issue)"]
    T --> D["Deterministic Detector (HIPAA 18 + PCI Luhn + ISO/SOC2 Secrets)"]
    D --> H["Salted HMAC-SHA256 Digest (No Raw PHI Stored)"]
    H --> SQL["Forge SQL Multi-Year Audit Vault (Human vs Bot)"]
    D --> G["Jira Workflow Validator (Blocks Transition Until Clean)"]
    H --> TWG["Teamwork Graph Cross-Surface Blast-Radius Scan"]
    AI["Rovo / Claude Code via cordon-mcp"] --> FW["Safe-Context Firewall"]
    FW -->|"Clean or Safe-Harbor De-identified"| AI
    FW -->|"Unredacted PHI/PCI (Strict Mode)"| BLK["BLOCKED + Logged to Forge SQL"]
```

### Core Components [Proposal (Agent)]
1. **Deterministic Multi-Framework Detector (`src/detector.js`):**
   - **HIPAA 18 Safe Harbor:** SSNs, Medical Record Numbers (MRNs), Medicare Beneficiary Identifiers (MBIs), DEA numbers, dates tied to clinical context (DOB/admission/discharge), phone/fax numbers, emails, street addresses, patient name context patterns, and ICD-10 diagnosis codes.
   - **PCI-DSS:** Credit/debit card PANs validated with **Luhn checksum** (prevents false alarms on random 16-digit build numbers) plus CVV context checks.
   - **ISO 27001 / SOC 2 Secrets:** AWS access keys (`AKIA...`), GitHub/GitLab PATs, Stripe keys, private key PEM headers, JWT tokens, and database connection strings.
   - **GDPR:** IBAN (mod-97 checksum), EU national IDs, and personal email + phone combinations.
   - **False-Positive Guard:** Ignores Jira issue keys (`CLIN-142`), semantic versions (`v2.14.0`), git commit SHAs, ISO build timestamps, and RFC 1918 private IPs so engineers are not spammed.
2. **Safe-Context MCP & Rovo Firewall (`rovo:mcp` + `rovo:agent` + `rovo:skill`):**
   - Exposes 5 MCP tools (`scan-issue-compliance`, `get-safe-context`, `trace-leak-blast-radius`, `verify-retention-ledger`, `list-noncompliant-issues`).
   - `get-safe-context` returns a **HIPAA Safe Harbor de-identified envelope** (`Jane Doe` -> `[PATIENT_1]`, `MRN-884120` -> `[MRN_1]`, `04/12/1982` -> `[YEAR_1982]`, SSN/PAN/keys scrubbed) or hard-blocks external AI access when policy is set to `Block`.
   - Healthcare and fintech teams can keep Rovo and Claude Code enabled safely without leaking raw PHI.
3. **Teamwork Graph Cross-Surface Blast-Radius (`src/twg.js`):**
   - Queries Teamwork Graph (with graceful Jira/Confluence REST fallback and explicit degraded badge) to find linked Jira issues and Confluence pages containing the **exact same HMAC-SHA256 token digest** of a leaked MRN, SSN, or key.
4. **Native Jira Workflow Gate (`jira:workflowValidator`) + Sidebar Badge (`jira:issueContext` `dynamicProperties`):**
   - Blocks issue transitions (e.g., `Triage -> In Progress` or `Review -> Done`) whenever unredacted findings remain open.
   - Displays `BLOCKED - 3 HIPAA` or `CLEAN` directly in the collapsed Jira sidebar before a user clicks.
5. **Permanent Human-vs-Bot Audit Vault (`@forge/sql`):**
   - Stores compliance scans, redaction receipts, waivers, and MCP access decisions in MySQL (`@forge/sql`) with a SHA-256 hash chain and explicit `actorType` (`HUMAN` vs `AUTOMATION` vs `ROVO_MCP`), solving Jira's 180-day log expiration.
6. **Native Atlassian Design System UI (`static/cordon-ui/`):**
   - Built strictly on Jira Light ADS tokens (`#FFFFFF`, `#F7F8F9`, `#DFE1E6`, `#0C66E4`, compact lozenges, tabular monospace counts) from line 1.
   - Zero dark-navy hero boxes, zero rainbow card borders, zero AI sparkles.

---

## 3. Does It Really Help People?

Yes, for four concrete roles every week:

- **Support Reps and Clinicians:** Get an immediate inline warning when they accidentally paste a patient's SSN or MRN, and fix it in **1 click** (`Redact with Safe Harbor tokens`) instead of manually hunting through comments.
- **Engineers Using Rovo / Claude Code:** Can finally use AI assistants on regulated projects because `cordon-mcp` serves de-identified `[PATIENT_1]` / `[MRN_1]` context automatically.
- **Privacy and Compliance Officers:** See every non-compliant issue across Jira + linked Confluence spread in one `Cordon Compliance Queue`, instead of discovering leaks months later during an audit.
- **External Auditors (HIPAA, ISO 27001, SOC 2, PCI-DSS):** Export a verifiable, hash-chained multi-year CSV/JSON audit packet showing every detection, who redacted it, whether the actor was human or AI, and that zero raw PHI was stored in the ledger.

---

## 4. Will People Understand How to Use It?

Yes, if we enforce strict zero-jargon UX rules [Proposal (Agent)]:

- **One-sentence plain English everywhere:** No cryptic regex IDs on the main screen. Show *"Found 1 SSN, 1 Medical Record Number, and 1 Credit Card in Description"* with exact highlighted category badges.
- **Three obvious actions only:**
  1. **Redact now (1 click):** Replaces detected values in the Jira issue description/comments with Safe Harbor placeholders (`[SSN_REDACTED]`, `[MRN_1]`) using `api.asUser()`.
  2. **Trace spread:** Shows every linked Jira issue and Confluence page that references the same leaked identifier.
  3. **Request exception (Privacy Officer only):** Allows a documented false-positive waiver under Separation of Duties (the person who pasted the text cannot waive their own finding).
- **1-Click Demo Seeder for Judges:** Seeds a realistic clinical support ticket containing synthetic HIPAA Safe Harbor PHI + a linked Confluence triage note + a clean engineering control ticket so any judge experiences the full detect -> block -> trace -> redact -> MCP safe-context flow in 60 seconds.

---

## 5. Will It Store Data?

**Critical Privacy Design [Proposal (Agent)]:** `Cordon` **NEVER stores raw PHI, raw SSNs, raw credit card numbers, or raw API secrets** in Forge SQL, KVS, or logs.

| Stored in `@forge/sql` / Forge Storage | Purpose | Contains Raw PHI/PCI? |
| :--- | :--- | :--- |
| `issue_key`, `project_key`, `framework` (`HIPAA`, `PCI`, `ISO27001`, `GDPR`) | Track compliance status and workflow gate | **No** |
| `category` (e.g., `SSN`, `MRN`, `PAN`), `location` (`description` / `comment:<id>`), `match_count` | Show where findings exist | **No** |
| `token_hmac` (`HMAC-SHA256(tenantSecret, normalizedValue)`) | Match cross-surface spread across linked Jira/Confluence items without ever storing the secret | **No** (one-way keyed digest; tenant secret stays in `kvs.setSecret()`) |
| `audit_ledger` (`actor_account_id`, `actor_type`, `action`, `timestamp`, `prev_hash`, `entry_hash`) | Multi-year tamper-evident compliance log past Jira's 180-day cap | **No** |
| `project_policy` (enabled frameworks, strict mode, MCP mode: `deidentify` or `block`) | Admin configuration per project | **No** |

---

## 6. How Can Someone Leak Data or Be Non-Compliant Despite Cordon? (Honest Boundaries)

No compliance app is magic. We must document these **6 real bypasses** honestly in `JUDGES.md`, `README.md`, and the UI so judges and security officers trust us:

1. **Unstructured or Misspelled Free-Text PHI:** A sentence like *"the elderly gentleman in room 4B who broke his hip Tuesday"* contains contextual PHI that deterministic pattern rules cannot catch without an LLM (and sending PHI to an external LLM would violate zero-egress).
2. **Flat Images, Screenshots, and Binary Attachments:** If a user uploads a screenshot of an EHR screen or a scanned PDF lab report, text-field scanning alone will not inspect image pixels.
   - *Mitigation [Proposal (Agent)]:* Flag unverified image/PDF attachments on HIPAA-protected issues with a yellow `Attachment unverified - review manually` notice (or optional local WASM OCR).
3. **Jira / Confluence Edit History Still Retains Pre-Redaction Revisions:** Redacting a Jira description or Confluence page via REST API removes the current text, but Jira's native issue change history and Confluence page version history can still contain the original text unless purged by an org admin.
   - *Mitigation [Proposal (Agent)]:* Surface an explicit amber callout after redaction: *"Current text redacted. Jira/Confluence history may retain prior revisions; follow your Atlassian org purge SOP if this was a live breach."*
4. **Window Between Paste and Trigger Execution:** Forge triggers (`avi:jira:updated:issue`) run asynchronously (typically 1-3 seconds after save). During those seconds, a user with Browse permission could read the raw text via Jira UI or JQL.
5. **Bypassing `cordon-mcp` via Raw Jira REST or Native Rovo Search:** If an org admin leaves raw Jira REST tokens or unrestricted Rovo indexing enabled on a HIPAA project, an external script can read Jira directly without going through `cordon-mcp`.
6. **Malicious Project Admin Disabling Policy:** A compromised Jira project admin could turn off frameworks or remove the workflow validator.
   - *Mitigation [Proposal (Agent)]:* Every policy change writes an immutable `POLICY_CHANGED` entry to the SHA-256 `@forge/sql` ledger, visible in the Compliance Queue and audit export.

---

## 7. What Will Cordon Do in Case of Non-Compliance?

When `Cordon` detects one or more unredacted findings on a Jira issue:

1. **Immediate Gate Lock:** Sets `gate.allowed = false` and updates the `cordon` Jira issue property so the collapsed sidebar shows `BLOCKED - N findings` and `jira:workflowValidator` blocks transitions (`Triage -> In Progress`, `Review -> Done`).
2. **Cross-Surface Blast-Radius Check:** Queries Teamwork Graph (and REST fallback) for linked Jira issues and Confluence pages and checks whether any linked item contains the same `token_hmac`.
3. **In-Issue Action Banner:** Shows exact finding counts by framework (`HIPAA`, `PCI-DSS`, `ISO 27001`, `GDPR`) and a 1-click **Redact with Safe Harbor tokens** button.
4. **Safe-Context AI Enforcement:** Any `cordon-mcp` call from Rovo or Claude Code immediately receives either a Safe Harbor de-identified payload or a `BLOCKED_UNREDACTED_PHI` refusal (per project policy), logged to `@forge/sql`.
5. **Escalation Option:** A 1-click **Open Breach Triage Task** button creates a linked Jira task in the security/privacy queue (with zero raw PHI copied into the triage ticket!) and logs the escalation in `@forge/sql`.
6. **Permanent Record:** Appends a hash-chained `VIOLATION_DETECTED` row to `@forge/sql` with `actorType: 'AUTOMATION'` so the event survives past Jira's 180-day limit.

---

## 8. Who Will Follow Through?

| Role | Responsibility | Where They Work |
| :--- | :--- | :--- |
| **Ticket Author / Support Rep / Engineer** | Fixes accidental leaks immediately using 1-click **Redact now** so their ticket unblocks. | Jira Issue Panel (`Cordon Guard`) + Sidebar Badge |
| **Privacy / Compliance Officer** | Reviews unresolved leaks in the cross-project queue, reviews linked Confluence blast-radius, approves or denies false-positive waivers (under Strict Separation of Duties), and exports audit packets. | Jira Global Page (`Cordon Compliance Queue`) |
| **Jira / Site Admin** | Attaches `Cordon Compliance Gate` to project workflows, sets enabled frameworks (`HIPAA`, `PCI`, `ISO`, `GDPR`), configures `cordon-mcp` mode (`De-identify` vs `Block`), and handles Atlassian history purge if a real breach occurred. | Project Settings / `Cordon` Policy Panel |
| **External Auditor** | Verifies the exported SHA-256 hash-chained ledger (confirming human vs. bot actions and zero raw PHI stored). | Offline JSON/CSV Audit Packet + CLI Verifier |

---

## 9. How Will This Be Checked? (Empirical Verification Plan)

1. **50-Case Zero-Label-Leakage Benchmark (`benchmarks/run-benchmark.mjs`):**
   - **25 Regulated Leak Cases:** Synthetic HIPAA 18 Safe Harbor clinical notes (SSN, MRN, MBI, DEA, DOB+Name, ICD-10, phone/email/address), PCI-DSS Luhn-valid PANs, ISO 27001/SOC 2 AWS/GitHub/Stripe/PEM secrets, GDPR IBANs, and multi-surface spread across linked issues.
   - **25 Clean Engineering False-Positive Traps:** Software release dates (`2026-12-22`), Jira keys (`MED-4092`), 16-digit non-Luhn build IDs, semantic versions (`12.4.89`), RFC 1918 IPs (`10.0.1.42`), git commit SHAs, and clinical documentation without patient identifiers.
   - **Target Metrics:** Precision >= 96%, Recall >= 96%, False-Positive Rate <= 4% on clean engineering traps, `0` raw PHI persisted in any SQL/KVS row, and p95 latency < 5 ms vs vanilla Jira (`0%` catch).
2. **Automated Unit, Contract, and Security Tests (`npm test`):**
   - Detector unit tests (all 4 frameworks + Luhn + IBAN mod-97 + false-positive traps).
   - Zero-raw-PHI persistence test (asserts zero raw SSN/MRN/PAN strings appear anywhere in SQL/KVS/audit logs).
   - Safe Harbor de-identification determinism test (`Jane Doe` -> `[PATIENT_1]` consistently across fields).
   - Workflow validator fail-closed test + Strict Separation of Duties waiver test (author cannot waive own leak).
   - All 5 `cordon-mcp` tool contract tests + permission checks (`asUser()`).
3. **Live Atlassian Cloud & Runs on Atlassian Verification:**
   - `forge lint` (0 errors), `forge deploy -e production`, and `forge eligibility -e production` confirming **Eligible for Runs on Atlassian** (zero external egress, zero `webtrigger`).
   - Clean-site install on `bettersandeep.atlassian.net` testing the 60-second demo flow live in Jira, Confluence, and Rovo Chat.
   - Visual `1440x900` headless Chrome check ensuring native Atlassian Design System polish (zero AI dashboard look).
