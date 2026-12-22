import crypto from 'node:crypto';
import { sql } from '@forge/sql';
import { kvs } from '@forge/kvs';
import { ALL_FRAMEWORKS, deidentifyText, validateCustomPattern } from './detector.js';

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
export const VALID_ACTOR_TYPES = Object.freeze(['HUMAN', 'AUTOMATION', 'ROVO_MCP']);
const TENANT_SECRET_KEY = 'cordon:tenant-hmac-secret';
const KVS_STATE_KEY = 'cordon:vault-fallback-state';

export const SQL_DDL_STATEMENTS = Object.freeze([
  `CREATE TABLE IF NOT EXISTS cordon_findings (
    id VARCHAR(96) NOT NULL PRIMARY KEY,
    issue_key VARCHAR(32) NOT NULL,
    project_key VARCHAR(32) NOT NULL,
    framework VARCHAR(16) NOT NULL,
    category VARCHAR(48) NOT NULL,
    label VARCHAR(128) NOT NULL,
    location VARCHAR(128) NOT NULL,
    masked_preview VARCHAR(128) NOT NULL,
    token_hmac VARCHAR(80) NOT NULL,
    status VARCHAR(16) NOT NULL,
    redacted_token VARCHAR(64) NULL,
    detected_at VARCHAR(40) NOT NULL,
    INDEX idx_cordon_findings_issue (issue_key),
    INDEX idx_cordon_findings_hmac (token_hmac)
  )`,
  `CREATE TABLE IF NOT EXISTS cordon_audit_ledger (
    seq BIGINT NOT NULL PRIMARY KEY,
    id VARCHAR(64) NOT NULL,
    timestamp VARCHAR(40) NOT NULL,
    issue_key VARCHAR(32) NOT NULL,
    action VARCHAR(40) NOT NULL,
    actor_account_id VARCHAR(128) NOT NULL,
    actor_display VARCHAR(128) NOT NULL,
    actor_type VARCHAR(16) NOT NULL,
    summary VARCHAR(512) NOT NULL,
    prev_hash VARCHAR(64) NOT NULL,
    entry_hash VARCHAR(64) NOT NULL,
    INDEX idx_cordon_ledger_issue (issue_key),
    INDEX idx_cordon_ledger_actor (actor_type)
  )`,
  `CREATE TABLE IF NOT EXISTS cordon_waivers (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    issue_key VARCHAR(32) NOT NULL,
    author_account_id VARCHAR(128) NOT NULL,
    approved_by_account_id VARCHAR(128) NOT NULL,
    approved_by_display VARCHAR(128) NOT NULL,
    reason VARCHAR(512) NOT NULL,
    approved_at VARCHAR(40) NOT NULL,
    finding_count INT NOT NULL,
    covered_hmacs_json TEXT NOT NULL,
    active TINYINT(1) NOT NULL DEFAULT 1,
    INDEX idx_cordon_waivers_issue (issue_key)
  )`,
  `CREATE TABLE IF NOT EXISTS cordon_policies (
    policy_key VARCHAR(64) NOT NULL PRIMARY KEY,
    enabled_frameworks_json VARCHAR(256) NOT NULL,
    mcp_mode VARCHAR(16) NOT NULL,
    strict_workflow_gate TINYINT(1) NOT NULL DEFAULT 1,
    updated_at VARCHAR(40) NOT NULL,
    updated_by VARCHAR(128) NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS cordon_issues (
    issue_key VARCHAR(32) NOT NULL PRIMARY KEY,
    project_key VARCHAR(32) NOT NULL,
    summary VARCHAR(255) NOT NULL,
    author_account_id VARCHAR(128) NOT NULL,
    author_display VARCHAR(128) NOT NULL,
    unverified_attachments_json TEXT NOT NULL,
    spread_json TEXT NOT NULL,
    redaction_notice_json TEXT NULL,
    escalation_issue_key VARCHAR(32) NULL,
    last_scanned_at VARCHAR(40) NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS cordon_custom_patterns (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    framework VARCHAR(16) NOT NULL,
    regex_source VARCHAR(256) NOT NULL,
    token VARCHAR(64) NOT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_at VARCHAR(40) NOT NULL,
    created_by VARCHAR(128) NOT NULL
  )`,
]);

export function defaultPolicy() {
  return {
    enabledFrameworks: [...ALL_FRAMEWORKS],
    mcpMode: 'deidentify',
    strictWorkflowGate: true,
    updatedAt: new Date().toISOString(),
    updatedBy: 'Cordon Default Policy',
  };
}

export function normalizeActorType(actorType) {
  if (VALID_ACTOR_TYPES.includes(actorType)) {
    return actorType;
  }
  return 'AUTOMATION';
}

/**
 * Scrubs any free-text metadata (issue summaries, waiver reasons, audit summaries)
 * before persistence so ZERO raw PHI, PCI, or secrets can ever enter SQL or KVS.
 */
export function sanitizeVaultText(text, maxLength = 500) {
  const raw = String(text ?? '').trim();
  if (!raw) {
    return '';
  }
  const scrubbed = deidentifyText(raw);
  const safe = scrubbed.redactedText;
  return safe.length > maxLength ? `${safe.slice(0, maxLength - 3)}...` : safe;
}

/**
 * Computes the canonical SHA-256 hash for a single audit ledger row.
 * Matches scripts/verify-audit-packet.mjs and the interactive sandbox offline verifier.
 */
export function computeEntryHash(entry) {
  const canonical = [
    entry.seq,
    entry.timestamp,
    entry.issueKey,
    entry.action,
    entry.actorAccountId,
    entry.actorType,
    entry.summary,
    entry.prevHash,
  ].join('|');
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Verifies full SHA-256 chain integrity across ordered ledger entries.
 */
export function verifyLedgerChain(entries) {
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      entryCount: 0,
      genesisHash: GENESIS_HASH,
      tipHash: GENESIS_HASH,
      brokenAtSeq: null,
      reason: 'Ledger entries must be an array.',
    };
  }

  const ordered = entries.slice().sort((a, b) => Number(a.seq) - Number(b.seq));
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < ordered.length; i += 1) {
    const entry = ordered[i];
    const expectedSeq = i + 1;
    if (Number(entry.seq) !== expectedSeq) {
      return {
        valid: false,
        entryCount: ordered.length,
        genesisHash: GENESIS_HASH,
        tipHash: ordered.length > 0 ? ordered[ordered.length - 1].entryHash : GENESIS_HASH,
        brokenAtSeq: entry.seq,
        reason: `Sequence gap at index ${i}: expected seq ${expectedSeq}, found ${entry.seq}.`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: ordered.length,
        genesisHash: GENESIS_HASH,
        tipHash: ordered[ordered.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Broken prevHash link at seq #${entry.seq}.`,
      };
    }
    const recomputed = computeEntryHash({
      seq: entry.seq,
      timestamp: entry.timestamp,
      issueKey: entry.issueKey,
      action: entry.action,
      actorAccountId: entry.actorAccountId,
      actorDisplay: entry.actorDisplay,
      actorType: entry.actorType,
      summary: entry.summary,
      prevHash: entry.prevHash,
    });
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        entryCount: ordered.length,
        genesisHash: GENESIS_HASH,
        tipHash: ordered[ordered.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Hash digest mismatch at seq #${entry.seq}.`,
      };
    }
    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    entryCount: ordered.length,
    genesisHash: GENESIS_HASH,
    tipHash: expectedPrev,
    brokenAtSeq: null,
    reason: null,
  };
}

function sanitizeFindingForStorage(issueKey, projectKey, finding) {
  return {
    id: String(finding.id),
    issueKey: String(issueKey),
    projectKey: String(projectKey),
    framework: String(finding.framework),
    category: String(finding.category),
    label: String(finding.label),
    location: sanitizeVaultText(finding.location || 'Description', 120),
    maskedPreview: String(finding.maskedPreview || '***').slice(0, 128),
    tokenHmac: String(finding.tokenHmac || ''),
    status: String(finding.status || 'OPEN'),
    redactedToken: finding.redactedToken ? String(finding.redactedToken).slice(0, 64) : undefined,
    detectedAt: String(finding.detectedAt || new Date().toISOString()),
  };
}

function sanitizeAttachmentForStorage(att) {
  return {
    id: String(att.id || ''),
    filename: sanitizeVaultText(att.filename || 'attachment', 180),
    mimeType: String(att.mimeType || 'application/octet-stream').slice(0, 96),
    sizeBytes: Number(att.sizeBytes) || 0,
    warning: sanitizeVaultText(
      att.warning || 'Image and PDF binary content is not inspected by text rules; verify manually.',
      240
    ),
  };
}

function sanitizeSpreadForStorage(spread) {
  if (!spread || typeof spread !== 'object') {
    return null;
  }
  const matches = Array.isArray(spread.matches)
    ? spread.matches.map((m) => ({
        id: String(m.id || ''),
        surface: m.surface === 'CONFLUENCE' ? 'CONFLUENCE' : 'JIRA',
        keyOrId: String(m.keyOrId || ''),
        title: sanitizeVaultText(m.title || '', 180),
        relationship: sanitizeVaultText(m.relationship || 'Linked', 96),
        matchedCategories: Array.isArray(m.matchedCategories)
          ? m.matchedCategories.map((c) => String(c))
          : [],
        tokenHmac: String(m.tokenHmac || ''),
        status: m.status === 'REDACTED' ? 'REDACTED' : 'EXPOSED',
        url: typeof m.url === 'string' ? sanitizeVaultText(m.url, 240) : undefined,
      }))
    : [];
  return {
    source: spread.source === 'TWG_LIVE' ? 'TWG_LIVE' : 'DEGRADED',
    sourceLabel: String(spread.sourceLabel || (spread.source === 'TWG_LIVE' ? 'TWG Live' : 'Degraded - REST Fallback')),
    sourceDetail: sanitizeVaultText(spread.sourceDetail || '', 300),
    scannedAt: String(spread.scannedAt || new Date().toISOString()),
    matches,
  };
}

function createEmptyMemoryState() {
  return {
    findingsByIssue: {},
    issues: {},
    waiversByIssue: {},
    policies: {
      GLOBAL: defaultPolicy(),
    },
    ledger: [],
    customPatterns: [],
    tenantSecret: null,
  };
}

async function execSqlQuery(sqlClient, query, params = []) {
  if (typeof sqlClient.prepare === 'function') {
    const stmt = sqlClient.prepare(query);
    if (params.length > 0 && typeof stmt.bindParams === 'function') {
      stmt.bindParams(...params);
    }
    return await stmt.execute();
  }
  if (typeof sqlClient.executeRaw === 'function') {
    return await sqlClient.executeRaw(query, params);
  }
  throw new Error('Unsupported Forge SQL client interface');
}

export function createVault(options = {}) {
  const sqlClient = options.sqlClient !== undefined ? options.sqlClient : sql;
  const kvsClient = options.kvsClient !== undefined ? options.kvsClient : kvs;
  const mem = createEmptyMemoryState();

  let sqlInitialized = false;
  let sqlAvailable = null;

  async function ensureSqlReady() {
    if (sqlAvailable === false || !sqlClient) {
      return false;
    }
    if (sqlInitialized && sqlAvailable === true) {
      return true;
    }
    try {
      for (const ddl of SQL_DDL_STATEMENTS) {
        if (typeof sqlClient.executeDDL === 'function') {
          await sqlClient.executeDDL(ddl);
        } else {
          await execSqlQuery(sqlClient, ddl);
        }
      }
      sqlInitialized = true;
      sqlAvailable = true;
      return true;
    } catch {
      sqlAvailable = false;
      return false;
    }
  }

  async function loadKvsState() {
    if (!kvsClient || typeof kvsClient.get !== 'function') {
      return { state: mem, persisted: false, backend: 'memory' };
    }
    try {
      const saved = await kvsClient.get(KVS_STATE_KEY);
      if (saved && typeof saved === 'object') {
        return { state: saved, persisted: true, backend: 'forge-kvs' };
      }
      return { state: structuredClone(mem), persisted: true, backend: 'forge-kvs' };
    } catch {
      return { state: mem, persisted: false, backend: 'memory' };
    }
  }

  async function saveKvsState(nextState) {
    if (!kvsClient || typeof kvsClient.set !== 'function') {
      Object.assign(mem, nextState);
      return { persisted: false, backend: 'memory' };
    }
    try {
      await kvsClient.set(KVS_STATE_KEY, nextState);
      return { persisted: true, backend: 'forge-kvs' };
    } catch {
      Object.assign(mem, nextState);
      return { persisted: false, backend: 'memory' };
    }
  }

  async function getTenantSecret() {
    if (kvsClient && typeof kvsClient.getSecret === 'function') {
      try {
        const existing = await kvsClient.getSecret(TENANT_SECRET_KEY);
        if (typeof existing === 'string' && existing.length >= 32) {
          return { secret: existing, persisted: true, backend: 'forge-kvs-secret' };
        }
        const generated = crypto.randomBytes(32).toString('hex');
        if (typeof kvsClient.setSecret === 'function') {
          await kvsClient.setSecret(TENANT_SECRET_KEY, generated);
          return { secret: generated, persisted: true, backend: 'forge-kvs-secret' };
        }
      } catch {
        // Fall back to ephemeral in-process secret when outside Forge runtime
      }
    }
    if (!mem.tenantSecret) {
      mem.tenantSecret = crypto.randomBytes(32).toString('hex');
    }
    return { secret: mem.tenantSecret, persisted: false, backend: 'memory' };
  }

  async function getPolicy(policyKey = 'GLOBAL') {
    if (await ensureSqlReady()) {
      try {
        const res = await execSqlQuery(
          sqlClient,
          'SELECT policy_key, enabled_frameworks_json, mcp_mode, strict_workflow_gate, updated_at, updated_by FROM cordon_policies WHERE policy_key = ? OR policy_key = ? LIMIT 2',
          [policyKey, 'GLOBAL']
        );
        const rows = res?.rows || [];
        const matched = rows.find((r) => r.policy_key === policyKey) || rows.find((r) => r.policy_key === 'GLOBAL');
        if (matched) {
          return {
            policy: {
              enabledFrameworks: JSON.parse(matched.enabled_frameworks_json),
              mcpMode: matched.mcp_mode === 'block' ? 'block' : 'deidentify',
              strictWorkflowGate: Boolean(matched.strict_workflow_gate),
              updatedAt: matched.updated_at,
              updatedBy: matched.updated_by,
            },
            persisted: true,
            backend: 'forge-sql',
          };
        }
        return { policy: defaultPolicy(), persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    const policy = loaded.state.policies?.[policyKey] || loaded.state.policies?.GLOBAL || defaultPolicy();
    return { policy: structuredClone(policy), persisted: loaded.persisted, backend: loaded.backend };
  }

  async function savePolicy(policyInput, policyKey = 'GLOBAL') {
    const enabledFrameworks = Array.isArray(policyInput.enabledFrameworks) && policyInput.enabledFrameworks.length > 0
      ? policyInput.enabledFrameworks.filter((fw) => ALL_FRAMEWORKS.includes(fw))
      : [...ALL_FRAMEWORKS];
    const policy = {
      enabledFrameworks: enabledFrameworks.length > 0 ? enabledFrameworks : [...ALL_FRAMEWORKS],
      mcpMode: policyInput.mcpMode === 'block' ? 'block' : 'deidentify',
      strictWorkflowGate:
        typeof policyInput.strictWorkflowGate === 'boolean' ? policyInput.strictWorkflowGate : true,
      updatedAt: policyInput.updatedAt || new Date().toISOString(),
      updatedBy: sanitizeVaultText(policyInput.updatedBy || 'Admin', 120),
    };

    if (await ensureSqlReady()) {
      try {
        await execSqlQuery(
          sqlClient,
          `INSERT INTO cordon_policies (policy_key, enabled_frameworks_json, mcp_mode, strict_workflow_gate, updated_at, updated_by)
           VALUES (?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             enabled_frameworks_json = VALUES(enabled_frameworks_json),
             mcp_mode = VALUES(mcp_mode),
             strict_workflow_gate = VALUES(strict_workflow_gate),
             updated_at = VALUES(updated_at),
             updated_by = VALUES(updated_by)`,
          [
            policyKey,
            JSON.stringify(policy.enabledFrameworks),
            policy.mcpMode,
            policy.strictWorkflowGate ? 1 : 0,
            policy.updatedAt,
            policy.updatedBy,
          ]
        );
        return { policy, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    loaded.state.policies = loaded.state.policies || {};
    loaded.state.policies[policyKey] = policy;
    const saved = await saveKvsState(loaded.state);
    return { policy, persisted: saved.persisted, backend: saved.backend };
  }

  async function saveIssueFindings(issueMeta, findingsList) {
    const issueKey = String(issueMeta.issueKey);
    const projectKey = String(issueMeta.projectKey || issueKey.split('-')[0] || 'PROJ');
    const now = issueMeta.lastScannedAt || new Date().toISOString();

    const safeFindings = (Array.isArray(findingsList) ? findingsList : []).map((f) =>
      sanitizeFindingForStorage(issueKey, projectKey, f)
    );
    const safeAttachments = (Array.isArray(issueMeta.unverifiedAttachments) ? issueMeta.unverifiedAttachments : []).map(
      sanitizeAttachmentForStorage
    );
    const safeSpread = sanitizeSpreadForStorage(issueMeta.spread) || {
      source: 'DEGRADED',
      sourceLabel: 'Degraded - REST Fallback',
      sourceDetail: 'Cross-surface spread scan not yet run.',
      scannedAt: now,
      matches: [],
    };
    const safeRedactionNotice = issueMeta.redactionNotice
      ? {
          redactedAt: String(issueMeta.redactionNotice.redactedAt || now),
          redactedCount: Number(issueMeta.redactionNotice.redactedCount) || 0,
          actorDisplay: sanitizeVaultText(issueMeta.redactionNotice.actorDisplay || 'User', 120),
          showHistoryPurgeNotice: Boolean(issueMeta.redactionNotice.showHistoryPurgeNotice),
        }
      : null;

    const safeIssue = {
      issueKey,
      projectKey,
      summary: sanitizeVaultText(issueMeta.summary || issueKey, 240),
      authorAccountId: String(issueMeta.authorAccountId || 'unknown-author'),
      authorDisplay: sanitizeVaultText(issueMeta.authorDisplay || 'Issue Author', 120),
      unverifiedAttachments: safeAttachments,
      spread: safeSpread,
      redactionNotice: safeRedactionNotice,
      escalationIssueKey: issueMeta.escalationIssueKey ? String(issueMeta.escalationIssueKey) : null,
      lastScannedAt: now,
    };

    if (await ensureSqlReady()) {
      try {
        await execSqlQuery(
          sqlClient,
          `INSERT INTO cordon_issues (
             issue_key, project_key, summary, author_account_id, author_display,
             unverified_attachments_json, spread_json, redaction_notice_json,
             escalation_issue_key, last_scanned_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             project_key = VALUES(project_key),
             summary = VALUES(summary),
             author_account_id = VALUES(author_account_id),
             author_display = VALUES(author_display),
             unverified_attachments_json = VALUES(unverified_attachments_json),
             spread_json = VALUES(spread_json),
             redaction_notice_json = VALUES(redaction_notice_json),
             escalation_issue_key = VALUES(escalation_issue_key),
             last_scanned_at = VALUES(last_scanned_at)`,
          [
            safeIssue.issueKey,
            safeIssue.projectKey,
            safeIssue.summary,
            safeIssue.authorAccountId,
            safeIssue.authorDisplay,
            JSON.stringify(safeIssue.unverifiedAttachments),
            JSON.stringify(safeIssue.spread),
            safeIssue.redactionNotice ? JSON.stringify(safeIssue.redactionNotice) : null,
            safeIssue.escalationIssueKey,
            safeIssue.lastScannedAt,
          ]
        );

        await execSqlQuery(sqlClient, 'DELETE FROM cordon_findings WHERE issue_key = ?', [issueKey]);
        for (const f of safeFindings) {
          await execSqlQuery(
            sqlClient,
            `INSERT INTO cordon_findings (
               id, issue_key, project_key, framework, category, label, location,
               masked_preview, token_hmac, status, redacted_token, detected_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              f.id,
              f.issueKey,
              f.projectKey,
              f.framework,
              f.category,
              f.label,
              f.location,
              f.maskedPreview,
              f.tokenHmac,
              f.status,
              f.redactedToken || null,
              f.detectedAt,
            ]
          );
        }
        return { issue: safeIssue, findings: safeFindings, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    loaded.state.issues = loaded.state.issues || {};
    loaded.state.findingsByIssue = loaded.state.findingsByIssue || {};
    loaded.state.issues[issueKey] = safeIssue;
    loaded.state.findingsByIssue[issueKey] = safeFindings;
    const saved = await saveKvsState(loaded.state);
    return { issue: safeIssue, findings: safeFindings, persisted: saved.persisted, backend: saved.backend };
  }

  async function getIssueRecord(issueKey) {
    if (await ensureSqlReady()) {
      try {
        const issueRes = await execSqlQuery(
          sqlClient,
          'SELECT * FROM cordon_issues WHERE issue_key = ? LIMIT 1',
          [issueKey]
        );
        const issueRow = issueRes?.rows?.[0];
        if (!issueRow) {
          return { record: null, findings: [], activeWaiver: null, persisted: true, backend: 'forge-sql' };
        }
        const findRes = await execSqlQuery(
          sqlClient,
          'SELECT * FROM cordon_findings WHERE issue_key = ? ORDER BY detected_at ASC',
          [issueKey]
        );
        const waiverRes = await execSqlQuery(
          sqlClient,
          'SELECT * FROM cordon_waivers WHERE issue_key = ? AND active = 1 ORDER BY approved_at DESC LIMIT 1',
          [issueKey]
        );
        const findings = (findRes?.rows || []).map((r) => ({
          id: r.id,
          framework: r.framework,
          category: r.category,
          label: r.label,
          location: r.location,
          maskedPreview: r.masked_preview,
          tokenHmac: r.token_hmac,
          status: r.status,
          redactedToken: r.redacted_token || undefined,
          detectedAt: r.detected_at,
        }));
        const w = waiverRes?.rows?.[0];
        const activeWaiver = w
          ? {
              id: w.id,
              authorAccountId: w.author_account_id,
              approvedByAccountId: w.approved_by_account_id,
              approvedByDisplay: w.approved_by_display,
              reason: w.reason,
              approvedAt: w.approved_at,
              findingCount: Number(w.finding_count) || 0,
              coveredHmacs: JSON.parse(w.covered_hmacs_json || '[]'),
            }
          : null;
        return {
          record: {
            issueKey: issueRow.issue_key,
            projectKey: issueRow.project_key,
            summary: issueRow.summary,
            authorAccountId: issueRow.author_account_id,
            authorDisplay: issueRow.author_display,
            unverifiedAttachments: JSON.parse(issueRow.unverified_attachments_json || '[]'),
            spread: JSON.parse(issueRow.spread_json || '{}'),
            redactionNotice: issueRow.redaction_notice_json
              ? JSON.parse(issueRow.redaction_notice_json)
              : null,
            escalationIssueKey: issueRow.escalation_issue_key || null,
            lastScannedAt: issueRow.last_scanned_at,
          },
          findings,
          activeWaiver,
          persisted: true,
          backend: 'forge-sql',
        };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    const record = loaded.state.issues?.[issueKey] || null;
    const findings = loaded.state.findingsByIssue?.[issueKey] || [];
    const activeWaiver = loaded.state.waiversByIssue?.[issueKey] || null;
    return {
      record: record ? structuredClone(record) : null,
      findings: structuredClone(findings),
      activeWaiver: activeWaiver ? structuredClone(activeWaiver) : null,
      persisted: loaded.persisted,
      backend: loaded.backend,
    };
  }

  async function listAllIssues() {
    if (await ensureSqlReady()) {
      try {
        const issuesRes = await execSqlQuery(
          sqlClient,
          'SELECT * FROM cordon_issues ORDER BY last_scanned_at DESC'
        );
        const findingsRes = await execSqlQuery(sqlClient, 'SELECT * FROM cordon_findings');
        const waiversRes = await execSqlQuery(sqlClient, 'SELECT * FROM cordon_waivers WHERE active = 1');

        const findingsMap = new Map();
        for (const r of findingsRes?.rows || []) {
          const list = findingsMap.get(r.issue_key) || [];
          list.push({
            id: r.id,
            framework: r.framework,
            category: r.category,
            label: r.label,
            location: r.location,
            maskedPreview: r.masked_preview,
            tokenHmac: r.token_hmac,
            status: r.status,
            redactedToken: r.redacted_token || undefined,
            detectedAt: r.detected_at,
          });
          findingsMap.set(r.issue_key, list);
        }

        const waiverMap = new Map();
        for (const w of waiversRes?.rows || []) {
          waiverMap.set(w.issue_key, {
            id: w.id,
            authorAccountId: w.author_account_id,
            approvedByAccountId: w.approved_by_account_id,
            approvedByDisplay: w.approved_by_display,
            reason: w.reason,
            approvedAt: w.approved_at,
            findingCount: Number(w.finding_count) || 0,
            coveredHmacs: JSON.parse(w.covered_hmacs_json || '[]'),
          });
        }

        const items = (issuesRes?.rows || []).map((row) => ({
          record: {
            issueKey: row.issue_key,
            projectKey: row.project_key,
            summary: row.summary,
            authorAccountId: row.author_account_id,
            authorDisplay: row.author_display,
            unverifiedAttachments: JSON.parse(row.unverified_attachments_json || '[]'),
            spread: JSON.parse(row.spread_json || '{}'),
            redactionNotice: row.redaction_notice_json ? JSON.parse(row.redaction_notice_json) : null,
            escalationIssueKey: row.escalation_issue_key || null,
            lastScannedAt: row.last_scanned_at,
          },
          findings: findingsMap.get(row.issue_key) || [],
          activeWaiver: waiverMap.get(row.issue_key) || null,
        }));

        return { items, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    const issueMap = loaded.state.issues || {};
    const items = Object.keys(issueMap).map((key) => ({
      record: structuredClone(issueMap[key]),
      findings: structuredClone(loaded.state.findingsByIssue?.[key] || []),
      activeWaiver: loaded.state.waiversByIssue?.[key]
        ? structuredClone(loaded.state.waiversByIssue[key])
        : null,
    }));
    items.sort((a, b) => String(b.record.lastScannedAt).localeCompare(String(a.record.lastScannedAt)));
    return { items, persisted: loaded.persisted, backend: loaded.backend };
  }

  async function saveWaiverRecord(waiverInput) {
    const waiver = {
      id: waiverInput.id || `waiv-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      issueKey: String(waiverInput.issueKey),
      authorAccountId: String(waiverInput.authorAccountId),
      approvedByAccountId: String(waiverInput.approvedByAccountId),
      approvedByDisplay: sanitizeVaultText(waiverInput.approvedByDisplay || 'Privacy Officer', 120),
      reason: sanitizeVaultText(waiverInput.reason || '', 480),
      approvedAt: waiverInput.approvedAt || new Date().toISOString(),
      findingCount: Number(waiverInput.findingCount) || 0,
      coveredHmacs: Array.isArray(waiverInput.coveredHmacs)
        ? Array.from(new Set(waiverInput.coveredHmacs.map((h) => String(h))))
        : [],
    };

    if (await ensureSqlReady()) {
      try {
        await execSqlQuery(sqlClient, 'UPDATE cordon_waivers SET active = 0 WHERE issue_key = ?', [
          waiver.issueKey,
        ]);
        await execSqlQuery(
          sqlClient,
          `INSERT INTO cordon_waivers (
             id, issue_key, author_account_id, approved_by_account_id, approved_by_display,
             reason, approved_at, finding_count, covered_hmacs_json, active
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
          [
            waiver.id,
            waiver.issueKey,
            waiver.authorAccountId,
            waiver.approvedByAccountId,
            waiver.approvedByDisplay,
            waiver.reason,
            waiver.approvedAt,
            waiver.findingCount,
            JSON.stringify(waiver.coveredHmacs),
          ]
        );
        return { waiver, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    loaded.state.waiversByIssue = loaded.state.waiversByIssue || {};
    loaded.state.waiversByIssue[waiver.issueKey] = waiver;
    const saved = await saveKvsState(loaded.state);
    return { waiver, persisted: saved.persisted, backend: saved.backend };
  }

  async function clearWaiver(issueKey) {
    if (await ensureSqlReady()) {
      try {
        await execSqlQuery(sqlClient, 'UPDATE cordon_waivers SET active = 0 WHERE issue_key = ?', [
          issueKey,
        ]);
        return { persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    if (loaded.state.waiversByIssue && loaded.state.waiversByIssue[issueKey]) {
      delete loaded.state.waiversByIssue[issueKey];
      const saved = await saveKvsState(loaded.state);
      return { persisted: saved.persisted, backend: saved.backend };
    }
    return { persisted: loaded.persisted, backend: loaded.backend };
  }

  async function appendAuditEntry(params) {
    const actorType = normalizeActorType(params.actorType);
    const timestamp = params.timestamp || new Date().toISOString();
    const issueKey = String(params.issueKey || 'GLOBAL');
    const action = String(params.action || 'SCAN_CLEAN');
    const actorAccountId = String(params.actorAccountId || 'cordon-system');
    const actorDisplay = sanitizeVaultText(params.actorDisplay || 'Cordon System', 120);
    const summary = sanitizeVaultText(params.summary || '', 480);

    if (await ensureSqlReady()) {
      try {
        const lastRes = await execSqlQuery(
          sqlClient,
          'SELECT seq, entry_hash FROM cordon_audit_ledger ORDER BY seq DESC LIMIT 1'
        );
        const lastRow = lastRes?.rows?.[0];
        const seq = lastRow ? Number(lastRow.seq) + 1 : 1;
        const prevHash = lastRow ? String(lastRow.entry_hash) : GENESIS_HASH;
        const base = {
          id: `led-${seq}`,
          seq,
          timestamp,
          issueKey,
          action,
          actorAccountId,
          actorDisplay,
          actorType,
          summary,
          prevHash,
        };
        const entry = {
          ...base,
          entryHash: computeEntryHash(base),
        };
        await execSqlQuery(
          sqlClient,
          `INSERT INTO cordon_audit_ledger (
             seq, id, timestamp, issue_key, action, actor_account_id,
             actor_display, actor_type, summary, prev_hash, entry_hash
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            entry.seq,
            entry.id,
            entry.timestamp,
            entry.issueKey,
            entry.action,
            entry.actorAccountId,
            entry.actorDisplay,
            entry.actorType,
            entry.summary,
            entry.prevHash,
            entry.entryHash,
          ]
        );
        return { entry, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    loaded.state.ledger = Array.isArray(loaded.state.ledger) ? loaded.state.ledger : [];
    const prev = loaded.state.ledger.length > 0 ? loaded.state.ledger[loaded.state.ledger.length - 1] : null;
    const seq = prev ? Number(prev.seq) + 1 : 1;
    const prevHash = prev ? String(prev.entryHash) : GENESIS_HASH;
    const base = {
      id: `led-${seq}`,
      seq,
      timestamp,
      issueKey,
      action,
      actorAccountId,
      actorDisplay,
      actorType,
      summary,
      prevHash,
    };
    const entry = {
      ...base,
      entryHash: computeEntryHash(base),
    };
    loaded.state.ledger.push(entry);
    const saved = await saveKvsState(loaded.state);
    return { entry, persisted: saved.persisted, backend: saved.backend };
  }

  async function listAuditEntries(filter = {}) {
    if (await ensureSqlReady()) {
      try {
        const res = filter.issueKey
          ? await execSqlQuery(
              sqlClient,
              'SELECT * FROM cordon_audit_ledger WHERE issue_key = ? ORDER BY seq ASC',
              [filter.issueKey]
            )
          : await execSqlQuery(sqlClient, 'SELECT * FROM cordon_audit_ledger ORDER BY seq ASC');
        const entries = (res?.rows || []).map((r) => ({
          id: r.id,
          seq: Number(r.seq),
          timestamp: r.timestamp,
          issueKey: r.issue_key,
          action: r.action,
          actorAccountId: r.actor_account_id,
          actorDisplay: r.actor_display,
          actorType: r.actor_type,
          summary: r.summary,
          prevHash: r.prev_hash,
          entryHash: r.entry_hash,
        }));
        return { entries, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    const all = Array.isArray(loaded.state.ledger) ? loaded.state.ledger : [];
    const filtered = filter.issueKey ? all.filter((e) => e.issueKey === filter.issueKey) : all;
    return {
      entries: structuredClone(filtered).sort((a, b) => Number(a.seq) - Number(b.seq)),
      persisted: loaded.persisted,
      backend: loaded.backend,
    };
  }

  async function verifyVaultLedger() {
    const { entries, persisted, backend } = await listAuditEntries();
    const verification = verifyLedgerChain(entries);
    return { ...verification, entries, persisted, backend };
  }

  async function listCustomPatterns() {
    if (await ensureSqlReady()) {
      try {
        const res = await execSqlQuery(
          sqlClient,
          'SELECT id, name, framework, regex_source, token, enabled, created_at, created_by FROM cordon_custom_patterns ORDER BY created_at ASC'
        );
        const patterns = (res?.rows || []).map((r) => ({
          id: r.id,
          name: r.name,
          framework: r.framework,
          regex: r.regex_source,
          token: r.token,
          enabled: Boolean(r.enabled),
          createdAt: r.created_at,
          createdBy: r.created_by,
        }));
        return { patterns, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    const patterns = Array.isArray(loaded.state.customPatterns) ? loaded.state.customPatterns : [];
    return {
      patterns: structuredClone(patterns),
      persisted: loaded.persisted,
      backend: loaded.backend,
    };
  }

  async function saveCustomPatterns(patternsInput = []) {
    const validated = [];
    for (const raw of Array.isArray(patternsInput) ? patternsInput : []) {
      const check = validateCustomPattern(raw);
      if (!check.valid) {
        throw new Error(check.error);
      }
      validated.push({
        ...check.pattern,
        name: sanitizeVaultText(check.pattern.name, 64),
        createdBy: sanitizeVaultText(check.pattern.createdBy, 120),
      });
    }

    if (await ensureSqlReady()) {
      try {
        await execSqlQuery(sqlClient, 'DELETE FROM cordon_custom_patterns');
        for (const p of validated) {
          await execSqlQuery(
            sqlClient,
            `INSERT INTO cordon_custom_patterns (
               id, name, framework, regex_source, token, enabled, created_at, created_by
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              p.id,
              p.name,
              p.framework,
              p.regex,
              p.token,
              p.enabled ? 1 : 0,
              p.createdAt,
              p.createdBy,
            ]
          );
        }
        return { patterns: validated, persisted: true, backend: 'forge-sql' };
      } catch {
        sqlAvailable = false;
      }
    }

    const loaded = await loadKvsState();
    loaded.state.customPatterns = validated;
    const saved = await saveKvsState(loaded.state);
    return { patterns: validated, persisted: saved.persisted, backend: saved.backend };
  }

  function dumpMemorySnapshot() {
    return structuredClone(mem);
  }

  function resetMemory() {
    const fresh = createEmptyMemoryState();
    Object.assign(mem, fresh);
  }

  return {
    getTenantSecret,
    getPolicy,
    savePolicy,
    saveIssueFindings,
    getIssueRecord,
    listAllIssues,
    saveWaiverRecord,
    clearWaiver,
    appendAuditEntry,
    listAuditEntries,
    verifyVaultLedger,
    listCustomPatterns,
    saveCustomPatterns,
    dumpMemorySnapshot,
    resetMemory,
  };
}

export const defaultVault = createVault();
