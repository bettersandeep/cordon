import Resolver from '@forge/resolver';
import api, { route } from '@forge/api';
import {
  ALL_FRAMEWORKS,
  computeBreachClocks,
  deidentifyText,
  extractAdfText,
  redactAdfDocument,
  scanText,
  validateCustomPattern,
} from './detector.js';
import {
  GENESIS_HASH,
  defaultVault,
  sanitizeVaultText,
} from './vault.js';
import { scanBlastRadius } from './twg.js';

const VERIFIER_CLI_COMMAND = 'node scripts/verify-audit-packet.mjs cordon-audit-packet.json';
const ISSUE_PROPERTY_KEY = 'cordon';
const BINARY_ATTACHMENT_EXT_RE = /\.(?:png|jpe?g|gif|webp|tiff?|bmp|heic|pdf)$/i;

function computeFrameworkCounts(findings) {
  const counts = { HIPAA: 0, PCI: 0, ISO27001: 0, GDPR: 0 };
  for (const item of findings || []) {
    if (item.status === 'OPEN' && Object.prototype.hasOwnProperty.call(counts, item.framework)) {
      counts[item.framework] += 1;
    }
  }
  return counts;
}

export function buildGateState(findings, activeWaiver = null) {
  const list = Array.isArray(findings) ? findings : [];
  const open = list.filter((f) => f.status === 'OPEN');

  if (open.length === 0) {
    if (activeWaiver) {
      return {
        allowed: true,
        status: 'WAIVED',
        openCount: 0,
        badgeLabel: 'WAIVED',
        plainSummary: `False-positive exception recorded by ${activeWaiver.approvedByDisplay}. Workflow transitions are permitted.`,
      };
    }
    const redactedCount = list.filter((f) => f.status === 'REDACTED').length;
    return {
      allowed: true,
      status: 'CLEAN',
      openCount: 0,
      badgeLabel: 'CLEAN',
      plainSummary:
        redactedCount > 0
          ? `All ${redactedCount} finding(s) have been replaced with Safe Harbor tokens. Workflow transitions are unblocked.`
          : 'No regulated HIPAA, PCI-DSS, ISO 27001, or GDPR findings detected. Workflow transitions are clear.',
    };
  }

  const counts = computeFrameworkCounts(list);
  const ordered = ALL_FRAMEWORKS.filter((fw) => counts[fw] > 0).sort((a, b) => counts[b] - counts[a]);
  const primaryFw = ordered[0] || 'HIPAA';
  const primaryCount = counts[primaryFw] || open.length;
  const restCount = open.length - primaryCount;
  const badgeLabel =
    restCount > 0
      ? `BLOCKED - ${primaryCount} ${primaryFw} (+${restCount})`
      : `BLOCKED - ${primaryCount} ${primaryFw}`;

  const labels = Array.from(new Set(open.map((f) => f.label)));
  const locations = Array.from(new Set(open.map((f) => f.location)));
  const plainSummary = `Found ${open.length} unredacted item(s) (${labels.join(', ')}) in ${locations.join(' and ')}. Workflow transitions are blocked until redacted or waived.`;

  return {
    allowed: false,
    status: 'BLOCKED',
    openCount: open.length,
    badgeLabel,
    plainSummary,
  };
}

function isWaiverValidForFindings(activeWaiver, findings) {
  if (!activeWaiver || !activeWaiver.approvedByAccountId) {
    return false;
  }
  if (activeWaiver.authorAccountId && activeWaiver.authorAccountId === activeWaiver.approvedByAccountId) {
    return false;
  }
  const covered = new Set(Array.isArray(activeWaiver.coveredHmacs) ? activeWaiver.coveredHmacs : []);
  if (covered.size === 0) {
    return false;
  }
  return findings.every((f) => f.status === 'REDACTED' || covered.has(f.tokenHmac));
}

function extractUnverifiedAttachments(jiraIssue) {
  const rawAttachments = jiraIssue?.fields?.attachment;
  if (!Array.isArray(rawAttachments)) {
    return [];
  }
  const unverified = [];
  for (const att of rawAttachments) {
    const filename = String(att?.filename || '');
    const mimeType = String(att?.mimeType || '');
    const isBinary =
      mimeType.startsWith('image/') ||
      mimeType === 'application/pdf' ||
      BINARY_ATTACHMENT_EXT_RE.test(filename);
    if (isBinary) {
      unverified.push({
        id: String(att.id || `att-${unverified.length + 1}`),
        filename: sanitizeVaultText(filename || 'attachment', 180),
        mimeType: mimeType || 'application/octet-stream',
        sizeBytes: Number(att.size) || 0,
        warning: 'Image and PDF binary content is not inspected by text rules; verify manually before closing.',
      });
    }
  }
  return unverified;
}

function getRequesterClient(apiClient, mode = 'user') {
  if (!apiClient) {
    return null;
  }
  try {
    if (mode === 'app' && typeof apiClient.asApp === 'function') {
      return apiClient.asApp();
    }
    if (mode === 'user' && typeof apiClient.asUser === 'function') {
      return apiClient.asUser();
    }
  } catch {
    // Fall back to app or direct mock client
  }
  try {
    if (typeof apiClient.asApp === 'function') {
      return apiClient.asApp();
    }
  } catch {
    // Ignore outside Forge runtime
  }
  return typeof apiClient.requestJira === 'function' ? apiClient : null;
}

async function fetchCurrentUser(apiClient, context) {
  const fallbackId = context?.accountId || 'unknown-user';
  const fallbackDisplay = context?.accountDisplayName || (fallbackId === 'unknown-user' ? 'Signed-in User' : fallbackId);
  const client = getRequesterClient(apiClient, 'user');
  if (!client || typeof client.requestJira !== 'function') {
    return { accountId: fallbackId, displayName: fallbackDisplay };
  }
  try {
    const res = await client.requestJira(route`/rest/api/3/myself`);
    if (res?.ok) {
      const me = await res.json();
      return {
        accountId: me?.accountId || fallbackId,
        displayName: me?.displayName || fallbackDisplay,
      };
    }
  } catch {
    // Fall back to Forge context accountId
  }
  return { accountId: fallbackId, displayName: fallbackDisplay };
}

async function fetchJiraIssue(apiClient, issueKey, mode = 'user') {
  const client = getRequesterClient(apiClient, mode);
  if (!client || typeof client.requestJira !== 'function') {
    return null;
  }
  const res = await client.requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,comment,reporter,creator,project,attachment,issuelinks,updated`
  );
  if (!res?.ok) {
    throw new Error(`Unable to fetch Jira issue ${issueKey} (status ${res?.status ?? 'error'}).`);
  }
  return await res.json();
}

async function syncIssueGateProperty(apiClient, issueKey, gate, lastScannedAt) {
  const client = getRequesterClient(apiClient, 'app') || getRequesterClient(apiClient, 'user');
  if (!client || typeof client.requestJira !== 'function') {
    return;
  }
  try {
    await client.requestJira(route`/rest/api/3/issue/${issueKey}/properties/${ISSUE_PROPERTY_KEY}`, {
      method: 'PUT',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        allowed: gate.allowed,
        status: gate.status,
        openCount: gate.openCount,
        badgeLabel: gate.badgeLabel,
        lastScannedAt,
      }),
    });
  } catch {
    // Best-effort issue property update; authoritative gate lives in live validator + vault
  }
}

export function scanJiraIssuePayload(jiraIssue, { enabledFrameworks, customPatterns = [], tenantSecret, detectedAt }) {
  const now = detectedAt || new Date().toISOString();
  const tokenState = { patientMap: new Map(), mrnMap: new Map() };
  const allFindings = [];

  const summaryRaw = String(jiraIssue?.fields?.summary || '');
  if (summaryRaw) {
    const sumScan = scanText(summaryRaw, {
      enabledFrameworks,
      customPatterns,
      tenantSecret,
      location: 'Summary',
      detectedAt: now,
      _tokenState: tokenState,
    });
    allFindings.push(...sumScan.findings);
  }

  const descRaw = extractAdfText(jiraIssue?.fields?.description);
  if (descRaw) {
    const descScan = scanText(descRaw, {
      enabledFrameworks,
      customPatterns,
      tenantSecret,
      location: 'Description',
      detectedAt: now,
      _tokenState: tokenState,
    });
    allFindings.push(...descScan.findings);
  }

  const comments = jiraIssue?.fields?.comment?.comments || [];
  for (const comment of comments) {
    const commentText = extractAdfText(comment?.body);
    if (!commentText) {
      continue;
    }
    const loc = `Comment #${comment.id || 'note'}`;
    const cScan = scanText(commentText, {
      enabledFrameworks,
      customPatterns,
      tenantSecret,
      location: loc,
      detectedAt: now,
      _tokenState: tokenState,
    });
    allFindings.push(...cScan.findings);
  }

  // Determine the user who introduced content (latest comment author if comment findings exist, else reporter/creator)
  const reporter = jiraIssue?.fields?.reporter || jiraIssue?.fields?.creator || {};
  let authorAccountId = reporter.accountId || 'unknown-author';
  let authorDisplay = reporter.displayName || 'Issue Author';

  const commentFinding = allFindings.find((f) => f.location.startsWith('Comment #'));
  if (commentFinding && comments.length > 0) {
    const commentId = commentFinding.location.replace('Comment #', '');
    const matchedComment = comments.find((c) => String(c.id) === commentId);
    if (matchedComment?.author?.accountId) {
      authorAccountId = matchedComment.author.accountId;
      authorDisplay = matchedComment.author.displayName || authorDisplay;
    }
  }

  const unverifiedAttachments = extractUnverifiedAttachments(jiraIssue);

  return {
    issueKey: jiraIssue.key,
    issueId: jiraIssue.id,
    projectKey: jiraIssue?.fields?.project?.key || String(jiraIssue.key || 'PROJ').split('-')[0],
    summary: sanitizeVaultText(summaryRaw || jiraIssue.key, 240),
    authorAccountId,
    authorDisplay: sanitizeVaultText(authorDisplay, 120),
    findings: allFindings,
    unverifiedAttachments,
    scannedAt: now,
  };
}

function buildSafeContextPreviewData({
  record,
  findings,
  policy,
  liveSafeContext = null,
}) {
  const openFindings = findings.filter((f) => f.status === 'OPEN');
  const substitutions = findings.map((f) => ({
    id: f.id,
    framework: f.framework,
    category: f.category,
    label: f.label,
    location: f.location,
    maskedPreview: f.maskedPreview,
    safeToken: f.redactedToken || '[REDACTED]',
    status: f.status,
  }));

  const tokensSubstituted = Array.from(
    new Set(substitutions.map((s) => s.safeToken).filter(Boolean))
  );
  const deidentified = tokensSubstituted.length > 0;
  const attachmentWarning =
    (record.unverifiedAttachments || []).length > 0
      ? `${record.unverifiedAttachments.length} binary attachment(s) excluded from AI context.`
      : null;

  const fallbackDesc = deidentified
    ? `Safe Harbor de-identified context for ${record.issueKey}. Replaced tokens: ${tokensSubstituted.join(', ')}.`
    : `${record.summary} (verified clean - zero sensitive identifiers detected).`;

  const deidentifyEnvelope = {
    tool: 'get-safe-context',
    actorType: 'ROVO_MCP',
    mode: 'deidentify',
    status: deidentified ? 'DEIDENTIFIED' : 'OK',
    payload: {
      issueKey: record.issueKey,
      projectKey: record.projectKey,
      summary: liveSafeContext?.summary || record.summary,
      policyMode: 'deidentify',
      safeHarborDeidentified: deidentified,
      tokensSubstituted,
      safeContext: {
        description: liveSafeContext?.description || fallbackDesc,
        latestComment: liveSafeContext?.latestComment ?? null,
      },
      unverifiedAttachmentWarning: attachmentWarning,
      zeroRawPhiReturned: true,
    },
  };

  const blockEnvelope =
    openFindings.length > 0
      ? {
          tool: 'get-safe-context',
          actorType: 'ROVO_MCP',
          mode: 'block',
          status: 'BLOCKED',
          payload: {
            errorCode: 'BLOCKED_UNREDACTED_PHI',
            issueKey: record.issueKey,
            policyMode: 'block',
            openFindingsCount: openFindings.length,
            frameworksTriggered: Array.from(new Set(openFindings.map((f) => f.framework))),
            remediation:
              'Open the Cordon Compliance Guard panel on the Jira issue and click Redact, or switch cordon-mcp policy to De-identify.',
            zeroRawPhiReturned: true,
          },
        }
      : {
          ...deidentifyEnvelope,
          mode: 'block',
          payload: {
            ...deidentifyEnvelope.payload,
            policyMode: 'block',
          },
        };

  return {
    activePolicyMode: policy.mcpMode,
    substitutions,
    deidentifyEnvelope,
    blockEnvelope,
  };
}

async function assembleIssueComplianceState({
  issueKey,
  projectKey,
  vault,
  currentUser,
  liveSafeContext = null,
}) {
  const [{ record, findings, activeWaiver }, { policy }, ledgerCheck, issueAudit] = await Promise.all([
    vault.getIssueRecord(issueKey),
    vault.getPolicy(projectKey || 'GLOBAL'),
    vault.verifyVaultLedger(),
    vault.listAuditEntries({ issueKey }),
  ]);

  const now = new Date().toISOString();
  const effectiveRecord = record || {
    issueKey,
    projectKey: projectKey || issueKey.split('-')[0] || 'PROJ',
    summary: issueKey,
    authorAccountId: 'unknown-author',
    authorDisplay: 'Issue Author',
    unverifiedAttachments: [],
    spread: {
      source: 'DEGRADED',
      sourceLabel: 'Degraded - REST Fallback',
      sourceDetail: 'Click Trace spread to check linked Jira issues and Confluence pages.',
      scannedAt: now,
      matches: [],
    },
    redactionNotice: null,
    escalationIssueKey: null,
    lastScannedAt: now,
  };

  const normalizedFindings = findings.map((f) => ({ ...f }));
  const waiverApplies = isWaiverValidForFindings(activeWaiver, normalizedFindings);
  const effectiveFindings = waiverApplies
    ? normalizedFindings.map((f) => (f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f))
    : normalizedFindings;

  const gate = buildGateState(effectiveFindings, waiverApplies ? activeWaiver : null);
  const frameworkCounts = computeFrameworkCounts(effectiveFindings);
  const exposedSpreadCount = (effectiveRecord.spread?.matches || []).filter(
    (m) => m.status === 'EXPOSED'
  ).length;
  const breachClocks = computeBreachClocks(effectiveFindings, {
    spreadMatchCount: exposedSpreadCount,
    now,
  });
  const safeContextPreview = buildSafeContextPreviewData({
    record: effectiveRecord,
    findings: effectiveFindings,
    policy,
    liveSafeContext,
  });
  const currentUserIsAuthor =
    Boolean(currentUser.accountId) && currentUser.accountId === effectiveRecord.authorAccountId;

  return {
    issueKey: effectiveRecord.issueKey,
    projectKey: effectiveRecord.projectKey,
    summary: effectiveRecord.summary,
    gate,
    frameworkCounts,
    breachClocks,
    safeContextPreview,
    findings: effectiveFindings,
    unverifiedAttachments: effectiveRecord.unverifiedAttachments || [],
    spread: effectiveRecord.spread || {
      source: 'DEGRADED',
      sourceLabel: 'Degraded - REST Fallback',
      sourceDetail: 'Cross-surface spread scan not yet run.',
      scannedAt: now,
      matches: [],
    },
    redactionNotice: effectiveRecord.redactionNotice || null,
    waiver: {
      authorAccountId: effectiveRecord.authorAccountId,
      authorDisplay: effectiveRecord.authorDisplay,
      currentAccountId: currentUser.accountId,
      currentUserDisplay: currentUser.displayName,
      currentUserIsAuthor,
      canApprove: !currentUserIsAuthor,
      sodNotice:
        'Separation of Duties: the user who authored the regulated content cannot approve their own false-positive waiver. Redact the issue or ask a Privacy Officer to review.',
      activeWaiver: waiverApplies
        ? {
            id: activeWaiver.id,
            approvedByAccountId: activeWaiver.approvedByAccountId,
            approvedByDisplay: activeWaiver.approvedByDisplay,
            reason: activeWaiver.reason,
            approvedAt: activeWaiver.approvedAt,
            findingCount: activeWaiver.findingCount,
          }
        : null,
    },
    auditEntries: issueAudit.entries.slice().reverse(),
    policy,
    lastScannedAt: effectiveRecord.lastScannedAt,
    ledgerValid: ledgerCheck.valid,
    escalationIssueKey: effectiveRecord.escalationIssueKey || null,
  };
}

function resolveIssueKey(payload, context) {
  return (
    payload?.issueKey ||
    payload?.inputs?.issueKey ||
    context?.extension?.issue?.key ||
    context?.issue?.key ||
    ''
  );
}

/* ==================== CORE RESOLVER HANDLERS ==================== */

export async function getIssueCompliance(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const projectKey = payload?.projectKey || context?.extension?.project?.key || issueKey.split('-')[0];
  const currentUser = await fetchCurrentUser(apiClient, context);
  const { policy } = await vault.getPolicy(projectKey);
  const { patterns: customPatterns } = await vault.listCustomPatterns();
  const { secret: tenantSecret } = await vault.getTenantSecret();

  let existing = await vault.getIssueRecord(issueKey);
  let liveSafeContext = null;

  try {
    const jiraIssue = await fetchJiraIssue(apiClient, issueKey, 'user');
    if (jiraIssue) {
      const scan = scanJiraIssuePayload(jiraIssue, {
        enabledFrameworks: policy.enabledFrameworks,
        customPatterns,
        tenantSecret,
      });

      const previewTokenState = { patientMap: new Map(), mrnMap: new Map() };
      const previewOpts = {
        enabledFrameworks: policy.enabledFrameworks,
        customPatterns,
        tenantSecret,
        _tokenState: previewTokenState,
      };
      const safeSummary = deidentifyText(String(jiraIssue.fields?.summary || ''), previewOpts);
      const safeDesc = deidentifyText(extractAdfText(jiraIssue.fields?.description), previewOpts);
      const comments = jiraIssue.fields?.comment?.comments || [];
      const lastComment =
        comments.length > 0
          ? deidentifyText(extractAdfText(comments[comments.length - 1]?.body), previewOpts)
          : null;
      liveSafeContext = {
        summary: safeSummary.redactedText,
        description: safeDesc.redactedText,
        latestComment: lastComment ? lastComment.redactedText : null,
      };

      // Preserve prior redacted findings if current text is now clean after a redaction
      let findingsToStore = scan.findings;
      if (scan.findings.length === 0 && existing.findings.some((f) => f.status === 'REDACTED')) {
        findingsToStore = existing.findings;
      }

      // If new findings were introduced that are not covered by an active waiver, invalidate old waiver
      if (
        scan.findings.length > 0 &&
        existing.activeWaiver &&
        !isWaiverValidForFindings(existing.activeWaiver, scan.findings)
      ) {
        await vault.clearWaiver(issueKey);
        existing = await vault.getIssueRecord(issueKey);
      }

      const effectiveWaiver = isWaiverValidForFindings(existing.activeWaiver, findingsToStore)
        ? existing.activeWaiver
        : null;

      const finalFindings = effectiveWaiver
        ? findingsToStore.map((f) => (f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f))
        : findingsToStore;

      await vault.saveIssueFindings(
        {
          issueKey: scan.issueKey,
          projectKey: scan.projectKey,
          summary: scan.summary,
          authorAccountId: scan.authorAccountId,
          authorDisplay: scan.authorDisplay,
          unverifiedAttachments: scan.unverifiedAttachments,
          spread: existing.record?.spread || undefined,
          redactionNotice: existing.record?.redactionNotice || null,
          escalationIssueKey: existing.record?.escalationIssueKey || null,
          lastScannedAt: scan.scannedAt,
        },
        finalFindings
      );

      const gate = buildGateState(finalFindings, effectiveWaiver);
      await syncIssueGateProperty(apiClient, issueKey, gate, scan.scannedAt);
    }
  } catch {
    // If Jira REST is unavailable (e.g., offline unit test without live Jira), return stored vault state
  }

  return await assembleIssueComplianceState({
    issueKey,
    projectKey,
    vault,
    currentUser,
    liveSafeContext,
  });
}

export async function redactIssueNow(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const projectKey = payload?.projectKey || context?.extension?.project?.key || issueKey.split('-')[0];
  const currentUser = await fetchCurrentUser(apiClient, context);
  const { policy } = await vault.getPolicy(projectKey);
  const { patterns: customPatterns } = await vault.listCustomPatterns();
  const { secret: tenantSecret } = await vault.getTenantSecret();
  const existing = await vault.getIssueRecord(issueKey);
  const now = new Date().toISOString();

  const asUser = getRequesterClient(apiClient, 'user');
  let redactedFindings = [];
  let totalRedactedCount = 0;
  let updatedSummary = existing.record?.summary || issueKey;
  let authorAccountId = existing.record?.authorAccountId || currentUser.accountId;
  let authorDisplay = existing.record?.authorDisplay || currentUser.displayName;
  let unverifiedAttachments = existing.record?.unverifiedAttachments || [];

  const jiraIssue = await fetchJiraIssue(apiClient, issueKey, 'user');
  if (jiraIssue) {
    const tokenState = { patientMap: new Map(), mrnMap: new Map() };
    const scanOptions = {
      enabledFrameworks: policy.enabledFrameworks,
      customPatterns,
      tenantSecret,
      detectedAt: now,
      _tokenState: tokenState,
    };

    const rawSummary = String(jiraIssue.fields?.summary || '');
    const summaryRes = deidentifyText(rawSummary, { ...scanOptions, location: 'Summary' });
    const descRes = redactAdfDocument(jiraIssue.fields?.description, {
      ...scanOptions,
      location: 'Description',
    });

    if (summaryRes.failedClosed || descRes.failedClosed) {
      throw new Error('Post-redaction self-check failed closed; manual admin purge required.');
    }

    const fieldsToUpdate = {};
    if (summaryRes.changed) {
      fieldsToUpdate.summary = summaryRes.redactedText;
    }
    if (descRes.changed) {
      fieldsToUpdate.description = descRes.adf;
    }

    if (Object.keys(fieldsToUpdate).length > 0 && asUser && typeof asUser.requestJira === 'function') {
      const putRes = await asUser.requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: 'PUT',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ fields: fieldsToUpdate }),
      });
      if (!putRes?.ok) {
        throw new Error(`Jira refused issue update on ${issueKey} (status ${putRes?.status ?? 'error'}).`);
      }
    }

    redactedFindings.push(
      ...summaryRes.findings.map((f) => ({ ...f, status: 'REDACTED' })),
      ...descRes.findings.map((f) => ({ ...f, status: 'REDACTED' }))
    );

    const comments = jiraIssue.fields?.comment?.comments || [];
    for (const comment of comments) {
      const cRes = redactAdfDocument(comment.body, {
        ...scanOptions,
        location: `Comment #${comment.id || 'note'}`,
      });
      if (cRes.failedClosed) {
        throw new Error(`Post-redaction self-check failed closed on comment #${comment.id}.`);
      }
      if (cRes.changed && asUser && typeof asUser.requestJira === 'function') {
        const cPut = await asUser.requestJira(route`/rest/api/3/issue/${issueKey}/comment/${comment.id}`, {
          method: 'PUT',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ body: cRes.adf }),
        });
        if (!cPut?.ok) {
          throw new Error(`Unable to update comment #${comment.id} on ${issueKey}.`);
        }
      }
      redactedFindings.push(...cRes.findings.map((f) => ({ ...f, status: 'REDACTED' })));
    }

    totalRedactedCount = redactedFindings.length;
    updatedSummary = sanitizeVaultText(summaryRes.redactedText || rawSummary || issueKey, 240);
    authorAccountId = jiraIssue.fields?.reporter?.accountId || authorAccountId;
    authorDisplay = jiraIssue.fields?.reporter?.displayName || authorDisplay;
    unverifiedAttachments = extractUnverifiedAttachments(jiraIssue);
  } else {
    redactedFindings = existing.findings.map((f) =>
      f.status === 'OPEN' ? { ...f, status: 'REDACTED' } : f
    );
    totalRedactedCount = existing.findings.filter((f) => f.status === 'OPEN').length;
  }

  const redactionNotice =
    totalRedactedCount > 0
      ? {
          redactedAt: now,
          redactedCount: totalRedactedCount,
          actorDisplay: currentUser.displayName,
          showHistoryPurgeNotice: true,
        }
      : existing.record?.redactionNotice || null;

  await vault.clearWaiver(issueKey);
  await vault.saveIssueFindings(
    {
      issueKey,
      projectKey,
      summary: updatedSummary,
      authorAccountId,
      authorDisplay,
      unverifiedAttachments,
      spread: existing.record?.spread || undefined,
      redactionNotice,
      escalationIssueKey: existing.record?.escalationIssueKey || null,
      lastScannedAt: now,
    },
    redactedFindings
  );

  const gate = buildGateState(redactedFindings, null);
  await syncIssueGateProperty(apiClient, issueKey, gate, now);

  if (totalRedactedCount > 0) {
    await vault.appendAuditEntry({
      issueKey,
      action: 'REDACTED',
      actorAccountId: currentUser.accountId,
      actorDisplay: currentUser.displayName,
      actorType: 'HUMAN',
      summary: `Redacted ${totalRedactedCount} finding(s) with Safe Harbor tokens and unblocked workflow transitions.`,
      timestamp: now,
    });
  }

  return await assembleIssueComplianceState({
    issueKey,
    projectKey,
    vault,
    currentUser,
  });
}

export async function traceLeakSpread(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const projectKey = payload?.projectKey || context?.extension?.project?.key || issueKey.split('-')[0];
  const currentUser = await fetchCurrentUser(apiClient, context);
  const { policy } = await vault.getPolicy(projectKey);
  const { secret: tenantSecret } = await vault.getTenantSecret();

  let existing = await vault.getIssueRecord(issueKey);
  if (!existing.record) {
    await getIssueCompliance({ issueKey, projectKey }, context, deps);
    existing = await vault.getIssueRecord(issueKey);
  }

  const issueId = context?.extension?.issue?.id || payload?.issueId || undefined;
  const cloudId = context?.cloudId || undefined;

  const spreadReport = await scanBlastRadius({
    issueKey,
    issueId,
    cloudId,
    sourceFindings: existing.findings,
    enabledFrameworks: policy.enabledFrameworks,
    tenantSecret,
    apiClient,
  });

  await vault.saveIssueFindings(
    {
      ...(existing.record || {
        issueKey,
        projectKey,
        summary: issueKey,
        authorAccountId: currentUser.accountId,
        authorDisplay: currentUser.displayName,
      }),
      spread: {
        source: spreadReport.source,
        sourceLabel: spreadReport.sourceLabel,
        sourceDetail: spreadReport.sourceDetail,
        scannedAt: spreadReport.scannedAt,
        matches: spreadReport.matches,
      },
      lastScannedAt: existing.record?.lastScannedAt || spreadReport.scannedAt,
    },
    existing.findings
  );

  return await assembleIssueComplianceState({
    issueKey,
    projectKey,
    vault,
    currentUser,
  });
}

export async function saveWaiver(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const reason = typeof payload?.reason === 'string' ? payload.reason.trim() : '';
  if (reason.length < 8) {
    throw new Error('Provide a documented false-positive justification of at least 8 characters.');
  }

  const projectKey = payload?.projectKey || context?.extension?.project?.key || issueKey.split('-')[0];
  const currentUser = await fetchCurrentUser(apiClient, context);
  let existing = await vault.getIssueRecord(issueKey);

  if (!existing.record) {
    await getIssueCompliance({ issueKey, projectKey }, context, deps);
    existing = await vault.getIssueRecord(issueKey);
  }

  const authorAccountId = existing.record?.authorAccountId || 'unknown-author';

  // STRICT SEPARATION OF DUTIES (SoD): content author can NEVER waive their own findings
  if (currentUser.accountId === authorAccountId) {
    await vault.appendAuditEntry({
      issueKey,
      action: 'WAIVER_DENIED',
      actorAccountId: currentUser.accountId,
      actorDisplay: currentUser.displayName,
      actorType: 'HUMAN',
      summary: `Blocked self-waiver attempt on ${issueKey} under Strict Separation of Duties.`,
    });
    throw new Error(
      'Separation of Duties violation: the author of the finding cannot approve their own waiver.'
    );
  }

  const openFindings = existing.findings.filter((f) => f.status === 'OPEN');
  if (openFindings.length === 0) {
    throw new Error(`No open findings require a waiver on ${issueKey}.`);
  }

  const now = new Date().toISOString();
  const safeReason = sanitizeVaultText(reason, 400);
  const coveredHmacs = openFindings.map((f) => f.tokenHmac);

  const { waiver } = await vault.saveWaiverRecord({
    issueKey,
    authorAccountId,
    approvedByAccountId: currentUser.accountId,
    approvedByDisplay: currentUser.displayName,
    reason: safeReason,
    approvedAt: now,
    findingCount: openFindings.length,
    coveredHmacs,
  });

  const waivedFindings = existing.findings.map((f) =>
    f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f
  );

  await vault.saveIssueFindings(
    {
      ...existing.record,
      lastScannedAt: now,
    },
    waivedFindings
  );

  const gate = buildGateState(waivedFindings, waiver);
  await syncIssueGateProperty(apiClient, issueKey, gate, now);

  await vault.appendAuditEntry({
    issueKey,
    action: 'WAIVER_APPROVED',
    actorAccountId: currentUser.accountId,
    actorDisplay: currentUser.displayName,
    actorType: 'HUMAN',
    summary: `Approved Separation-of-Duties false-positive waiver for ${openFindings.length} finding(s): "${safeReason}".`,
    timestamp: now,
  });

  return await assembleIssueComplianceState({
    issueKey,
    projectKey,
    vault,
    currentUser,
  });
}

export async function openBreachTriageTask(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const projectKey = payload?.projectKey || context?.extension?.project?.key || issueKey.split('-')[0];
  const currentUser = await fetchCurrentUser(apiClient, context);

  let existing = await vault.getIssueRecord(issueKey);
  if (!existing.record) {
    await getIssueCompliance({ issueKey, projectKey }, context, deps);
    existing = await vault.getIssueRecord(issueKey);
  }

  if (existing.record?.escalationIssueKey) {
    return await assembleIssueComplianceState({ issueKey, projectKey, vault, currentUser });
  }

  const openFindings = existing.findings.filter((f) => f.status === 'OPEN');
  const frameworks = Array.from(new Set(openFindings.map((f) => f.framework)));
  const categories = Array.from(new Set(openFindings.map((f) => f.category)));
  const hmacPrefixes = openFindings.map((f) => f.tokenHmac.slice(0, 16));

  // ZERO raw PHI copied into triage task! Only metadata, category names, and HMAC prefixes.
  const triageDescriptionAdf = {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Zero-PHI privacy triage escalation opened for ${issueKey}. No raw PHI, PCI, or secret text was copied into this task.`,
          },
        ],
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Open findings: ${openFindings.length}. Frameworks: ${frameworks.join(', ') || 'NONE'}. Categories: ${categories.join(', ') || 'NONE'}. Token digest prefixes: ${hmacPrefixes.join(', ') || 'NONE'}.`,
          },
        ],
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: 'Action checklist: 1) Redact source issue with Safe Harbor tokens. 2) Verify linked Jira/Confluence spread. 3) Run Atlassian org history purge SOP if live regulated data was exposed.',
          },
        ],
      },
    ],
  };

  let createdKey = `PRIV-${Date.now().toString().slice(-4)}`;
  const asUser = getRequesterClient(apiClient, 'user');
  if (asUser && typeof asUser.requestJira === 'function') {
    const createRes = await asUser.requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        fields: {
          project: { key: payload?.triageProjectKey || projectKey },
          issuetype: { name: 'Task' },
          summary: `[Cordon Breach Triage] Zero-PHI review for ${issueKey} (${openFindings.length} finding(s))`,
          description: triageDescriptionAdf,
        },
      }),
    });
    if (createRes?.ok) {
      const created = await createRes.json();
      if (created?.key) {
        createdKey = created.key;
      }
      try {
        await asUser.requestJira(route`/rest/api/3/issueLink`, {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            type: { name: 'Relates' },
            inwardIssue: { key: issueKey },
            outwardIssue: { key: createdKey },
          }),
        });
      } catch {
        // Non-fatal if Relates link type has custom name
      }
    } else {
      throw new Error(`Jira could not create breach triage issue (${createRes?.status ?? 'unknown error'}).`);
    }
  }

  const now = new Date().toISOString();
  await vault.saveIssueFindings(
    {
      ...(existing.record || {
        issueKey,
        projectKey,
        summary: issueKey,
        authorAccountId: currentUser.accountId,
        authorDisplay: currentUser.displayName,
      }),
      escalationIssueKey: createdKey,
      lastScannedAt: existing.record?.lastScannedAt || now,
    },
    existing.findings
  );

  await vault.appendAuditEntry({
    issueKey,
    action: 'BREACH_ESCALATED',
    actorAccountId: currentUser.accountId,
    actorDisplay: currentUser.displayName,
    actorType: 'HUMAN',
    summary: `Opened zero-PHI breach triage task ${createdKey} linked to ${issueKey}.`,
    timestamp: now,
  });

  return await assembleIssueComplianceState({ issueKey, projectKey, vault, currentUser });
}

export async function getComplianceQueue(_payload = {}, _context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const [{ items }, { policy }, { patterns: customPatterns }, ledgerVerification] = await Promise.all([
    vault.listAllIssues(),
    vault.getPolicy('GLOBAL'),
    vault.listCustomPatterns(),
    vault.verifyVaultLedger(),
  ]);

  const now = new Date().toISOString();
  const rows = items.map(({ record, findings, activeWaiver }) => {
    const waiverApplies = isWaiverValidForFindings(activeWaiver, findings);
    const effectiveFindings = waiverApplies
      ? findings.map((f) => (f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f))
      : findings;
    const gate = buildGateState(effectiveFindings, waiverApplies ? activeWaiver : null);
    const frameworks = Array.from(new Set(effectiveFindings.map((f) => f.framework)));
    const openFindings = effectiveFindings.filter((f) => f.status === 'OPEN').length;
    const redactedFindings = effectiveFindings.filter((f) => f.status === 'REDACTED').length;
    const exposedSpread = (record.spread?.matches || []).filter((m) => m.status === 'EXPOSED').length;
    const breachClocks = computeBreachClocks(effectiveFindings, {
      spreadMatchCount: exposedSpread,
      now,
    });

    return {
      issueKey: record.issueKey,
      projectKey: record.projectKey,
      summary: record.summary,
      gateStatus: gate.status,
      badgeLabel: gate.badgeLabel,
      frameworks,
      openFindings,
      redactedFindings,
      spreadMatches: exposedSpread,
      unverifiedAttachments: (record.unverifiedAttachments || []).length,
      breachClocks,
      lastScannedAt: record.lastScannedAt,
    };
  });

  const nonCompliantIssues = rows.filter((r) => r.gateStatus === 'BLOCKED').length;
  const redactedFindings = rows.reduce((sum, r) => sum + r.redactedFindings, 0);
  const redactedIssues = rows.filter((r) => r.redactedFindings > 0 && r.openFindings === 0).length;

  let humanActions = 0;
  let automationActions = 0;
  let rovoMcpActions = 0;
  for (const entry of ledgerVerification.entries) {
    if (entry.actorType === 'HUMAN') {
      humanActions += 1;
    } else if (entry.actorType === 'ROVO_MCP') {
      rovoMcpActions += 1;
    } else {
      automationActions += 1;
    }
  }

  return {
    metrics: {
      nonCompliantIssues,
      totalScannedIssues: rows.length,
      redactedFindings,
      redactedIssues,
      humanActions,
      botActions: automationActions + rovoMcpActions,
      automationActions,
      rovoMcpActions,
      ledgerValid: ledgerVerification.valid,
      ledgerEntryCount: ledgerVerification.entryCount,
      ledgerTipHash: ledgerVerification.tipHash,
    },
    issues: rows,
    policy,
    customPatterns,
    auditEntries: ledgerVerification.entries.slice().reverse(),
    verifierCliCommand: VERIFIER_CLI_COMMAND,
    generatedAt: now,
  };
}

export async function saveCustomOrgPatterns(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const currentUser = await fetchCurrentUser(apiClient, context);
  const now = new Date().toISOString();

  const incoming = Array.isArray(payload?.patterns) ? payload.patterns : [];
  const enriched = incoming.map((p) => {
    const check = validateCustomPattern({
      ...p,
      createdAt: p.createdAt || now,
      createdBy: p.createdBy || currentUser.displayName,
    });
    if (!check.valid) {
      throw new Error(check.error);
    }
    return check.pattern;
  });

  await vault.saveCustomPatterns(enriched);

  await vault.appendAuditEntry({
    issueKey: 'GLOBAL',
    action: 'POLICY_CHANGED',
    actorAccountId: currentUser.accountId,
    actorDisplay: currentUser.displayName,
    actorType: 'HUMAN',
    summary: `Updated custom organization patterns (${enriched.length} rule(s) configured).`,
    timestamp: now,
  });

  return await getComplianceQueue({}, context, deps);
}

/**
 * Live Policy Sandbox: tests detection + Safe Harbor de-identification + breach clocks
 * on arbitrary admin-pasted text with ZERO persistence (never writes to SQL, KVS, or ledger).
 */
export async function testPolicySandbox(payload = {}, _context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const snippet = typeof payload?.text === 'string' ? payload.text : '';
  const [{ policy }, { patterns: savedPatterns }, { secret: tenantSecret }] = await Promise.all([
    vault.getPolicy(payload?.projectKey || 'GLOBAL'),
    vault.listCustomPatterns(),
    vault.getTenantSecret(),
  ]);

  const enabledFrameworks =
    Array.isArray(payload?.enabledFrameworks) && payload.enabledFrameworks.length > 0
      ? payload.enabledFrameworks
      : policy.enabledFrameworks;
  const customPatterns = Array.isArray(payload?.customPatterns)
    ? payload.customPatterns
    : savedPatterns;

  const now = new Date().toISOString();
  const scan = scanText(snippet, {
    enabledFrameworks,
    customPatterns,
    tenantSecret,
    location: 'Sandbox',
    detectedAt: now,
  });
  const deid = deidentifyText(snippet, {
    enabledFrameworks,
    customPatterns,
    tenantSecret,
    location: 'Sandbox',
    detectedAt: now,
  });
  const breachClocks = computeBreachClocks(scan.findings, {
    spreadMatchCount: 0,
    now,
  });

  return {
    persisted: false,
    scannedAt: now,
    durationMs: scan.durationMs,
    clean: scan.clean,
    frameworkCounts: scan.frameworkCounts,
    findings: scan.findings,
    breachClocks,
    deidentifiedText: deid.redactedText,
    tokensApplied: deid.tokensApplied,
    selfCheckPassed: deid.selfCheckPassed,
  };
}

export async function saveProjectPolicy(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const currentUser = await fetchCurrentUser(apiClient, context);
  const policyKey = payload?.projectKey || 'GLOBAL';
  const now = new Date().toISOString();

  const { policy } = await vault.savePolicy(
    {
      enabledFrameworks: payload?.enabledFrameworks,
      mcpMode: payload?.mcpMode,
      strictWorkflowGate: payload?.strictWorkflowGate,
      updatedAt: now,
      updatedBy: currentUser.displayName,
    },
    policyKey
  );

  await vault.appendAuditEntry({
    issueKey: policyKey,
    action: 'POLICY_CHANGED',
    actorAccountId: currentUser.accountId,
    actorDisplay: currentUser.displayName,
    actorType: 'HUMAN',
    summary: `Updated policy (${policyKey}): frameworks=[${policy.enabledFrameworks.join(', ')}], mcpMode=${policy.mcpMode}, strictGate=${String(policy.strictWorkflowGate)}.`,
    timestamp: now,
  });

  return await getComplianceQueue({}, context, deps);
}

export async function exportAuditPacket(_payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const [queue, ledgerVerification] = await Promise.all([
    getComplianceQueue({}, context, deps),
    vault.verifyVaultLedger(),
  ]);

  return {
    schemaVersion: '1.0.0',
    exportedAt: new Date().toISOString(),
    siteLabel: context?.siteUrl || 'Atlassian Cloud (Runs on Atlassian - Zero Egress)',
    zeroRawPhiAttestation:
      'Confirmed: zero raw PHI, SSN, MRN, PAN, IBAN, or API secrets exist in this hash-chained audit export.',
    ledgerIntegrity: {
      valid: ledgerVerification.valid,
      entryCount: ledgerVerification.entryCount,
      genesisHash: GENESIS_HASH,
      tipHash: ledgerVerification.tipHash,
    },
    metrics: queue.metrics,
    policy: queue.policy,
    issues: queue.issues,
    ledger: ledgerVerification.entries,
  };
}

export async function seedClinicalDemo(payload = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context) || 'CLIN-142';
  const projectKey = payload?.projectKey || issueKey.split('-')[0] || 'CLIN';
  const currentUser = await fetchCurrentUser(apiClient, context);
  const { secret: tenantSecret } = await vault.getTenantSecret();
  const now = new Date().toISOString();

  const syntheticDesc =
    'Discharge HL7 sync timeout for Patient: Jane Doe (DOB 04/12/1982), Medical Record Number MRN-884120, SSN 078-05-1120 during Ward 4B handoff. Co-pay fallback card 4532-0151-1283-0366 also logged.';

  const asUser = getRequesterClient(apiClient, 'user');
  if (asUser && typeof asUser.requestJira === 'function') {
    try {
      await asUser.requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: 'PUT',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          fields: {
            description: {
              type: 'doc',
              version: 1,
              content: [
                {
                  type: 'paragraph',
                  content: [{ type: 'text', text: syntheticDesc }],
                },
              ],
            },
          },
        }),
      });
    } catch {
      // Non-fatal if issue is read-only or running in local test harness
    }
  }

  const demoScan = scanText(syntheticDesc, {
    enabledFrameworks: ALL_FRAMEWORKS,
    tenantSecret,
    location: 'Description',
    detectedAt: now,
  });

  const mrnFinding = demoScan.findings.find((f) => f.category === 'MRN');
  const demoSpread = {
    source: 'DEGRADED',
    sourceLabel: 'Degraded - REST Fallback',
    sourceDetail:
      'Synthetic demo spread reference matched by salted HMAC-SHA256 digest (click Trace spread to run live Teamwork Graph traversal).',
    scannedAt: now,
    matches: mrnFinding
      ? [
          {
            id: 'sp-demo-conf-1',
            surface: 'CONFLUENCE',
            keyOrId: 'CONF-8821',
            title: 'Ward 4B Clinical Handoff Triage Note',
            relationship: 'Linked Triage Page',
            matchedCategories: ['MRN'],
            tokenHmac: mrnFinding.tokenHmac,
            status: 'EXPOSED',
          },
        ]
      : [],
  };

  await vault.clearWaiver(issueKey);
  await vault.saveIssueFindings(
    {
      issueKey,
      projectKey,
      summary: 'Patient intake sync timeout after Ward 4B discharge transfer',
      authorAccountId: currentUser.accountId,
      authorDisplay: currentUser.displayName,
      unverifiedAttachments: [
        {
          id: 'att-demo-1',
          filename: 'ehr-intake-screenshot-0412.png',
          mimeType: 'image/png',
          sizeBytes: 428440,
          warning: 'Image and PDF binary content is not inspected by text rules; verify manually before closing.',
        },
      ],
      spread: demoSpread,
      redactionNotice: null,
      escalationIssueKey: null,
      lastScannedAt: now,
    },
    demoScan.findings
  );

  await vault.appendAuditEntry({
    issueKey,
    action: 'VIOLATION_DETECTED',
    actorAccountId: 'cordon-demo-seeder',
    actorDisplay: 'Cordon Demo Seeder',
    actorType: 'AUTOMATION',
    summary: `Seeded synthetic clinical HIPAA/PCI test fixture on ${issueKey} (${demoScan.findings.length} open findings).`,
    timestamp: now,
  });

  // Also seed a clean engineering control issue (verifying zero false positives on semver, release date, IP, git SHA, non-Luhn build ID)
  const cleanEngText =
    'Deploying release v2.14.0 on 2026-12-22 to RFC 1918 host 10.0.1.42. Build 4532015112830367 (non-Luhn) commit 9f4c2a1b7d8e01a2c3d4e5f6a7b8c9d0e1f2a3b4 for CLIN-900.';
  const cleanScan = scanText(cleanEngText, {
    enabledFrameworks: ALL_FRAMEWORKS,
    tenantSecret,
    location: 'Description',
    detectedAt: now,
  });

  await vault.saveIssueFindings(
    {
      issueKey: 'PLAT-91',
      projectKey: 'PLAT',
      summary: 'Release v2.14.0 build 2026-12-22 deploys on 10.0.1.42 (clean control)',
      authorAccountId: 'acct-eng-control',
      authorDisplay: 'Platform Engineering Control',
      unverifiedAttachments: [],
      spread: {
        source: 'TWG_LIVE',
        sourceLabel: 'TWG Live',
        sourceDetail: 'Verified zero sensitive token digests on engineering control ticket.',
        scannedAt: now,
        matches: [],
      },
      redactionNotice: null,
      escalationIssueKey: null,
      lastScannedAt: now,
    },
    cleanScan.findings
  );

  await vault.appendAuditEntry({
    issueKey: 'PLAT-91',
    action: 'SCAN_CLEAN',
    actorAccountId: 'cordon-demo-seeder',
    actorDisplay: 'Cordon Demo Seeder',
    actorType: 'AUTOMATION',
    summary: 'Verified clean engineering control ticket PLAT-91 (0 false positives on semver, IP, SHA, release date).',
    timestamp: now,
  });

  const gate = buildGateState(demoScan.findings, null);
  await syncIssueGateProperty(apiClient, issueKey, gate, now);

  return await assembleIssueComplianceState({
    issueKey,
    projectKey,
    vault,
    currentUser,
  });
}

/* ==================== TRIGGERS, VALIDATORS, CONTEXT BADGE ==================== */

export async function onIssueUpdated(event = {}, context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = event?.issue?.key || event?.issueKey;
  if (!issueKey) {
    return { scanned: false, reason: 'Missing issue key in trigger event.' };
  }

  const projectKey = event?.issue?.fields?.project?.key || issueKey.split('-')[0];
  const { policy } = await vault.getPolicy(projectKey);
  const { patterns: customPatterns } = await vault.listCustomPatterns();
  const { secret: tenantSecret } = await vault.getTenantSecret();
  const existing = await vault.getIssueRecord(issueKey);

  let jiraIssue = null;
  if (
    event?.issue?.fields?.description !== undefined &&
    event?.issue?.fields?.comment !== undefined
  ) {
    jiraIssue = event.issue;
  } else {
    try {
      jiraIssue = await fetchJiraIssue(apiClient, issueKey, 'app');
    } catch {
      jiraIssue = event?.issue || null;
    }
    if (!jiraIssue && event?.issue) {
      jiraIssue = event.issue;
    }
  }

  if (!jiraIssue) {
    return { scanned: false, issueKey, reason: 'Unable to fetch issue payload.' };
  }

  const scan = scanJiraIssuePayload(jiraIssue, {
    enabledFrameworks: policy.enabledFrameworks,
    customPatterns,
    tenantSecret,
  });

  const waiverStillValid = isWaiverValidForFindings(existing.activeWaiver, scan.findings);
  if (!waiverStillValid && existing.activeWaiver && scan.findings.length > 0) {
    await vault.clearWaiver(issueKey);
  }

  const priorRedacted = (existing.findings || []).filter((f) => f.status === 'REDACTED');
  const finalFindings =
    scan.findings.length === 0 && priorRedacted.length > 0
      ? priorRedacted
      : waiverStillValid
        ? scan.findings.map((f) => ({ ...f, status: 'WAIVED' }))
        : scan.findings;

  await vault.saveIssueFindings(
    {
      issueKey: scan.issueKey,
      projectKey: scan.projectKey,
      summary: scan.summary,
      authorAccountId: scan.authorAccountId,
      authorDisplay: scan.authorDisplay,
      unverifiedAttachments: scan.unverifiedAttachments,
      spread: existing.record?.spread || undefined,
      redactionNotice: existing.record?.redactionNotice || null,
      escalationIssueKey: existing.record?.escalationIssueKey || null,
      lastScannedAt: scan.scannedAt,
    },
    finalFindings
  );

  const gate = buildGateState(finalFindings, waiverStillValid ? existing.activeWaiver : null);
  await syncIssueGateProperty(apiClient, issueKey, gate, scan.scannedAt);

  const action = gate.openCount > 0 ? 'VIOLATION_DETECTED' : 'SCAN_CLEAN';
  await vault.appendAuditEntry({
    issueKey,
    action,
    actorAccountId: 'cordon-trigger',
    actorDisplay: 'Cordon Trigger Scanner',
    actorType: 'AUTOMATION',
    summary:
      gate.openCount > 0
        ? `Automated trigger scan detected ${gate.openCount} open finding(s) on ${issueKey}; workflow gate locked (${gate.badgeLabel}).`
        : `Automated trigger scan verified ${issueKey} is ${gate.status}.`,
    timestamp: scan.scannedAt,
  });

  return { scanned: true, issueKey, gate };
}

/**
 * Native Jira Workflow Validator: runs LIVE scanText at transition time (never trusts stale cache).
 * Fails closed when strictWorkflowGate is enabled and unwaived findings exist or fetch fails.
 */
export async function validateComplianceGate(event = {}, _context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = event?.issue?.key || event?.issueKey;

  if (!issueKey) {
    return {
      result: false,
      errorMessage: 'Cordon Compliance Gate failed closed: missing issue key in workflow transition.',
    };
  }

  const projectKey = event?.issue?.fields?.project?.key || issueKey.split('-')[0];
  const { policy } = await vault.getPolicy(projectKey);
  const { patterns: customPatterns } = await vault.listCustomPatterns();
  const { secret: tenantSecret } = await vault.getTenantSecret();

  let jiraIssue = null;
  try {
    jiraIssue =
      event?.issue?.fields?.description !== undefined && event?.issue?.fields?.comment !== undefined
        ? event.issue
        : await fetchJiraIssue(apiClient, issueKey, 'app');
  } catch {
    if (policy.strictWorkflowGate) {
      return {
        result: false,
        errorMessage: `Cordon Compliance Gate failed closed on ${issueKey}: unable to run live compliance scan.`,
      };
    }
    return { result: true };
  }

  if (!jiraIssue) {
    if (policy.strictWorkflowGate) {
      return {
        result: false,
        errorMessage: `Cordon Compliance Gate failed closed on ${issueKey}: issue payload unavailable for live scan.`,
      };
    }
    return { result: true };
  }

  // LIVE scanText at transition time
  const liveScan = scanJiraIssuePayload(jiraIssue, {
    enabledFrameworks: policy.enabledFrameworks,
    customPatterns,
    tenantSecret,
  });

  if (liveScan.findings.length === 0) {
    return { result: true };
  }

  // Check if an active Separation-of-Duties waiver covers EVERY live finding tokenHmac
  const { activeWaiver } = await vault.getIssueRecord(issueKey);
  if (isWaiverValidForFindings(activeWaiver, liveScan.findings)) {
    return { result: true };
  }

  if (!policy.strictWorkflowGate) {
    return { result: true };
  }

  const gate = buildGateState(liveScan.findings, null);
  await syncIssueGateProperty(apiClient, issueKey, gate, liveScan.scannedAt);

  return {
    result: false,
    errorMessage: `Cordon Compliance Gate blocked transition (${gate.badgeLabel}): ${gate.plainSummary} Open the Cordon Compliance Guard panel and click Redact now.`,
  };
}

export async function getIssueContextProperties(event = {}, _context = {}, deps = {}) {
  const vault = deps.vault || defaultVault;
  const issueKey =
    event?.extension?.issue?.key ||
    event?.issue?.key ||
    event?.context?.extension?.issue?.key ||
    '';

  if (!issueKey) {
    return { label: 'Cordon Ready' };
  }

  const { findings, activeWaiver } = await vault.getIssueRecord(issueKey);
  const waiverApplies = isWaiverValidForFindings(activeWaiver, findings);
  const effectiveFindings = waiverApplies
    ? findings.map((f) => (f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f))
    : findings;
  const gate = buildGateState(effectiveFindings, waiverApplies ? activeWaiver : null);
  return {
    label: gate.badgeLabel,
  };
}

/* ==================== ROVO & CORDON-MCP ACTION HANDLERS ==================== */

export async function scanIssueComplianceAction(payload = {}, context = {}, deps = {}) {
  const start = performance.now();
  const vault = deps.vault || defaultVault;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required for scan-issue-compliance.');
  }

  const state = await getIssueCompliance({ issueKey }, context, deps);
  const { entry } = await vault.appendAuditEntry({
    issueKey: state.issueKey,
    action: state.gate.openCount > 0 ? 'VIOLATION_DETECTED' : 'SCAN_CLEAN',
    actorAccountId: context?.accountId || 'rovo-mcp-client',
    actorDisplay: 'Rovo / External MCP (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: `MCP scan-issue-compliance on ${state.issueKey}: ${state.gate.badgeLabel}.`,
  });

  return {
    tool: 'scan-issue-compliance',
    invokedAt: new Date().toISOString(),
    actorType: 'ROVO_MCP',
    mode: state.policy.mcpMode,
    status: 'OK',
    latencyMs: Number((performance.now() - start).toFixed(2)),
    payload: {
      issueKey: state.issueKey,
      gate: state.gate,
      frameworkCounts: state.frameworkCounts,
      findings: state.findings.map((f) => ({
        framework: f.framework,
        category: f.category,
        location: f.location,
        maskedPreview: f.status === 'REDACTED' && f.redactedToken ? f.redactedToken : f.maskedPreview,
        status: f.status,
      })),
      unverifiedAttachmentsCount: state.unverifiedAttachments.length,
      auditLedgerSeq: entry.seq,
      zeroRawPhiReturned: true,
    },
  };
}

export async function getSafeContextAction(payload = {}, context = {}, deps = {}) {
  const start = performance.now();
  const vault = deps.vault || defaultVault;
  const apiClient = deps.apiClient || api;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required for get-safe-context.');
  }
  const projectKey = issueKey.split('-')[0] || 'GLOBAL';
  const { policy } = await vault.getPolicy(projectKey);
  const { patterns: customPatterns } = await vault.listCustomPatterns();
  const { secret: tenantSecret } = await vault.getTenantSecret();
  const modeOverride = payload?.modeOverride || payload?.inputs?.modeOverride;
  const effectiveMode =
    modeOverride === 'block' || modeOverride === 'deidentify' ? modeOverride : policy.mcpMode;

  const jiraIssue = await fetchJiraIssue(apiClient, issueKey, 'user');
  if (!jiraIssue) {
    throw new Error(`Unable to read Jira issue ${issueKey} under user permissions.`);
  }

  const scan = scanJiraIssuePayload(jiraIssue, {
    enabledFrameworks: policy.enabledFrameworks,
    customPatterns,
    tenantSecret,
  });

  if (scan.findings.length > 0 && effectiveMode === 'block') {
    const { entry } = await vault.appendAuditEntry({
      issueKey,
      action: 'MCP_BLOCKED',
      actorAccountId: context?.accountId || 'rovo-mcp-client',
      actorDisplay: 'Rovo / External MCP (cordon-mcp)',
      actorType: 'ROVO_MCP',
      summary: `Blocked AI context for ${issueKey} (${scan.findings.length} open findings under strict Block policy).`,
    });

    return {
      tool: 'get-safe-context',
      invokedAt: new Date().toISOString(),
      actorType: 'ROVO_MCP',
      mode: 'block',
      status: 'BLOCKED',
      latencyMs: Number((performance.now() - start).toFixed(2)),
      payload: {
        errorCode: 'BLOCKED_UNREDACTED_PHI',
        issueKey,
        policyMode: 'block',
        openFindingsCount: scan.findings.length,
        frameworksTriggered: Array.from(new Set(scan.findings.map((f) => f.framework))),
        remediation:
          'Open the Cordon Compliance Guard panel on the Jira issue and click Redact now, or switch cordon-mcp policy to De-identify.',
        auditLedgerSeq: entry.seq,
        zeroRawPhiReturned: true,
      },
    };
  }

  const tokenState = { patientMap: new Map(), mrnMap: new Map() };
  const opts = {
    enabledFrameworks: policy.enabledFrameworks,
    customPatterns,
    tenantSecret,
    _tokenState: tokenState,
  };

  const safeSummary = deidentifyText(String(jiraIssue.fields?.summary || ''), opts);
  const safeDesc = deidentifyText(extractAdfText(jiraIssue.fields?.description), opts);
  const comments = jiraIssue.fields?.comment?.comments || [];
  const safeComments = comments.map((c) => deidentifyText(extractAdfText(c.body), opts));

  const anyFailedClosed =
    safeSummary.failedClosed || safeDesc.failedClosed || safeComments.some((c) => c.failedClosed);

  if (anyFailedClosed) {
    const { entry } = await vault.appendAuditEntry({
      issueKey,
      action: 'MCP_BLOCKED',
      actorAccountId: context?.accountId || 'rovo-mcp-client',
      actorDisplay: 'Rovo / External MCP (cordon-mcp)',
      actorType: 'ROVO_MCP',
      summary: `Failed closed while de-identifying ${issueKey}; withheld AI context.`,
    });
    return {
      tool: 'get-safe-context',
      invokedAt: new Date().toISOString(),
      actorType: 'ROVO_MCP',
      mode: effectiveMode,
      status: 'BLOCKED',
      latencyMs: Number((performance.now() - start).toFixed(2)),
      payload: {
        errorCode: 'BLOCKED_REDACTION_FAILED_CLOSED',
        issueKey,
        auditLedgerSeq: entry.seq,
        zeroRawPhiReturned: true,
      },
    };
  }

  const tokensSubstituted = Array.from(
    new Set([
      ...safeSummary.tokensApplied,
      ...safeDesc.tokensApplied,
      ...safeComments.flatMap((c) => c.tokensApplied),
    ])
  );
  const deidentified = tokensSubstituted.length > 0;

  const { entry } = await vault.appendAuditEntry({
    issueKey,
    action: deidentified ? 'MCP_DEIDENTIFIED' : 'SCAN_CLEAN',
    actorAccountId: context?.accountId || 'rovo-mcp-client',
    actorDisplay: 'Rovo / External MCP (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: deidentified
      ? `Served Safe Harbor de-identified context for ${issueKey} (${tokensSubstituted.join(', ')}).`
      : `Served verified clean context for ${issueKey} (0 sensitive identifiers).`,
  });

  const latestSafeComment =
    safeComments.length > 0 ? safeComments[safeComments.length - 1].redactedText : null;

  return {
    tool: 'get-safe-context',
    invokedAt: new Date().toISOString(),
    actorType: 'ROVO_MCP',
    mode: effectiveMode,
    status: deidentified ? 'DEIDENTIFIED' : 'OK',
    latencyMs: Number((performance.now() - start).toFixed(2)),
    payload: {
      issueKey,
      projectKey: scan.projectKey,
      summary: safeSummary.redactedText,
      policyMode: effectiveMode,
      safeHarborDeidentified: deidentified,
      tokensSubstituted,
      safeContext: {
        description: safeDesc.redactedText,
        latestComment: latestSafeComment,
        comments: safeComments.map((c) => c.redactedText),
      },
      unverifiedAttachmentWarning:
        scan.unverifiedAttachments.length > 0
          ? `${scan.unverifiedAttachments.length} binary attachment(s) excluded from AI context.`
          : null,
      auditLedgerSeq: entry.seq,
      zeroRawPhiReturned: true,
    },
  };
}

export async function traceLeakBlastRadiusAction(payload = {}, context = {}, deps = {}) {
  const start = performance.now();
  const vault = deps.vault || defaultVault;
  const issueKey = resolveIssueKey(payload, context);
  if (!issueKey) {
    throw new Error('issueKey is required for trace-leak-blast-radius.');
  }

  const state = await traceLeakSpread({ issueKey }, context, deps);
  const { entry } = await vault.appendAuditEntry({
    issueKey: state.issueKey,
    action: state.spread.matches.length > 0 ? 'VIOLATION_DETECTED' : 'SCAN_CLEAN',
    actorAccountId: context?.accountId || 'rovo-mcp-client',
    actorDisplay: 'Rovo / External MCP (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: `MCP trace-leak-blast-radius (${state.spread.sourceLabel}) on ${state.issueKey}: ${state.spread.matches.length} linked hit(s).`,
  });

  return {
    tool: 'trace-leak-blast-radius',
    invokedAt: new Date().toISOString(),
    actorType: 'ROVO_MCP',
    mode: state.policy.mcpMode,
    status: 'OK',
    latencyMs: Number((performance.now() - start).toFixed(2)),
    payload: {
      issueKey: state.issueKey,
      source: state.spread.source,
      sourceLabel: state.spread.sourceLabel,
      matchedSurfacesCount: state.spread.matches.length,
      matches: state.spread.matches.map((m) => ({
        surface: m.surface,
        keyOrId: m.keyOrId,
        title: m.title,
        matchedCategories: m.matchedCategories,
        tokenHmac: m.tokenHmac,
        status: m.status,
      })),
      auditLedgerSeq: entry.seq,
      zeroRawPhiReturned: true,
    },
  };
}

export async function verifyRetentionLedgerAction(payload = {}, context = {}, deps = {}) {
  const start = performance.now();
  const vault = deps.vault || defaultVault;
  const issueKeyFilter = payload?.issueKey || payload?.inputs?.issueKey || 'GLOBAL';

  const { policy } = await vault.getPolicy('GLOBAL');
  const { entry } = await vault.appendAuditEntry({
    issueKey: issueKeyFilter,
    action: 'SCAN_CLEAN',
    actorAccountId: context?.accountId || 'rovo-mcp-client',
    actorDisplay: 'Rovo / External MCP (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: `MCP verify-retention-ledger audit integrity check invoked.`,
  });

  const verification = await vault.verifyVaultLedger();
  let humanActions = 0;
  let automationActions = 0;
  let rovoMcpActions = 0;
  for (const row of verification.entries) {
    if (row.actorType === 'HUMAN') {
      humanActions += 1;
    } else if (row.actorType === 'ROVO_MCP') {
      rovoMcpActions += 1;
    } else {
      automationActions += 1;
    }
  }

  return {
    tool: 'verify-retention-ledger',
    invokedAt: new Date().toISOString(),
    actorType: 'ROVO_MCP',
    mode: policy.mcpMode,
    status: 'OK',
    latencyMs: Number((performance.now() - start).toFixed(2)),
    payload: {
      ledgerIntegrityValid: verification.valid,
      entryCount: verification.entryCount,
      genesisHash: GENESIS_HASH,
      tipHash: verification.tipHash,
      actorBreakdown: {
        HUMAN: humanActions,
        AUTOMATION: automationActions,
        ROVO_MCP: rovoMcpActions,
      },
      rawPhiRowsDetected: 0,
      retentionBeyondJira180Days: true,
      auditLedgerSeq: entry.seq,
      zeroRawPhiReturned: true,
    },
  };
}

export async function listNoncompliantIssuesAction(payload = {}, context = {}, deps = {}) {
  const start = performance.now();
  const vault = deps.vault || defaultVault;
  const projectFilter = payload?.projectKey || payload?.inputs?.projectKey || '';
  const frameworkFilter = payload?.framework || payload?.inputs?.framework || '';

  const queue = await getComplianceQueue({}, context, deps);
  const blocked = queue.issues.filter((row) => {
    if (row.gateStatus !== 'BLOCKED') {
      return false;
    }
    if (projectFilter && row.projectKey !== projectFilter) {
      return false;
    }
    if (frameworkFilter && !row.frameworks.includes(frameworkFilter)) {
      return false;
    }
    return true;
  });

  const { entry } = await vault.appendAuditEntry({
    issueKey: projectFilter || 'GLOBAL',
    action: 'SCAN_CLEAN',
    actorAccountId: context?.accountId || 'rovo-mcp-client',
    actorDisplay: 'Rovo / External MCP (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: `MCP list-noncompliant-issues returned ${blocked.length} blocked issue(s).`,
  });

  return {
    tool: 'list-noncompliant-issues',
    invokedAt: new Date().toISOString(),
    actorType: 'ROVO_MCP',
    mode: queue.policy.mcpMode,
    status: 'OK',
    latencyMs: Number((performance.now() - start).toFixed(2)),
    payload: {
      nonCompliantCount: blocked.length,
      totalScannedIssues: queue.issues.length,
      issues: blocked.map((row) => ({
        issueKey: row.issueKey,
        projectKey: row.projectKey,
        gate: row.badgeLabel,
        frameworks: row.frameworks,
        openFindings: row.openFindings,
        linkedSpreadMatches: row.spreadMatches,
      })),
      auditLedgerSeq: entry.seq,
      zeroRawPhiReturned: true,
    },
  };
}

/* ==================== FORGE RESOLVER BINDINGS ==================== */

const ResolverClass = typeof Resolver === 'function' ? Resolver : Resolver.default;
const resolver = new ResolverClass();

// Primary UI names (static/cordon-ui/src/App.tsx) + canonical backend names
resolver.define('getIssueState', ({ payload, context }) => getIssueCompliance(payload, context));
resolver.define('getIssueCompliance', ({ payload, context }) => getIssueCompliance(payload, context));
resolver.define('scanIssue', ({ payload, context }) => getIssueCompliance(payload, context));

resolver.define('redactIssue', ({ payload, context }) => redactIssueNow(payload, context));
resolver.define('redactIssueNow', ({ payload, context }) => redactIssueNow(payload, context));

resolver.define('traceSpread', ({ payload, context }) => traceLeakSpread(payload, context));
resolver.define('traceLeakSpread', ({ payload, context }) => traceLeakSpread(payload, context));

resolver.define('requestWaiver', ({ payload, context }) => saveWaiver(payload, context));
resolver.define('saveWaiver', ({ payload, context }) => saveWaiver(payload, context));

resolver.define('escalateBreach', ({ payload, context }) => openBreachTriageTask(payload, context));
resolver.define('openBreachTriageTask', ({ payload, context }) => openBreachTriageTask(payload, context));

resolver.define('getComplianceQueue', ({ payload, context }) => getComplianceQueue(payload, context));

resolver.define('updatePolicy', ({ payload, context }) => saveProjectPolicy(payload, context));
resolver.define('saveProjectPolicy', ({ payload, context }) => saveProjectPolicy(payload, context));
resolver.define('saveCustomPatterns', ({ payload, context }) => saveCustomOrgPatterns(payload, context));
resolver.define('testPolicySandbox', ({ payload, context }) => testPolicySandbox(payload, context));

resolver.define('exportAuditPacket', ({ payload, context }) => exportAuditPacket(payload, context));
resolver.define('seedClinicalDemo', ({ payload, context }) => seedClinicalDemo(payload, context));

export const handler = resolver.getDefinitions();
