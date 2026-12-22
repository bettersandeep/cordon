import type {
  ActorType,
  AuditActionType,
  AuditLedgerEntry,
  AuditPacketExport,
  BreachClock,
  ComplianceFinding,
  CompliancePolicy,
  ComplianceQueueState,
  CustomOrgPattern,
  ForgeViewContext,
  FrameworkId,
  GateStatus,
  IssueComplianceState,
  McpInvocationResult,
  McpPolicyMode,
  McpToolName,
  PolicySandboxResult,
  QueueIssueRow,
  RedactionNotice,
  SafeContextPreview,
  SpreadMatch,
  TwgSourceStatus,
  UnverifiedAttachment,
  WaiverRecord,
} from '../types';

export type PlaygroundActorPersona = 'author' | 'privacy_officer';

interface SandboxIssueRecord {
  issueKey: string;
  projectKey: string;
  summary: string;
  authorAccountId: string;
  authorDisplay: string;
  descriptionText: string;
  commentText: string | null;
  findings: ComplianceFinding[];
  unverifiedAttachments: UnverifiedAttachment[];
  spreadSource: TwgSourceStatus;
  spreadSourceDetail: string;
  spreadScannedAt: string;
  spreadMatches: SpreadMatch[];
  redactionNotice: RedactionNotice | null;
  activeWaiver: WaiverRecord | null;
  lastScannedAt: string;
  escalationIssueKey: string | null;
}

interface SandboxStore {
  mode: 'issue' | 'global';
  activeIssueKey: string;
  persona: PlaygroundActorPersona;
  policy: CompliancePolicy;
  customPatterns: CustomOrgPattern[];
  issues: Record<string, SandboxIssueRecord>;
  ledger: AuditLedgerEntry[];
  escalationCounter: number;
}

const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
const VERIFIER_CLI_COMMAND = 'node scripts/verify-audit-packet.mjs cordon-audit-packet.json';

const PERSONAS: Record<PlaygroundActorPersona, { accountId: string; display: string }> = {
  author: {
    accountId: 'acct-support-104',
    display: 'Jordan Patel (Support Rep)',
  },
  privacy_officer: {
    accountId: 'acct-privacy-002',
    display: 'Dr. Elena Vance (Privacy Officer)',
  },
};

/* Pure TypeScript FIPS 180-4 SHA-256 for deterministic offline-verifiable hash chaining */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

function sha256Hex(message: string): string {
  const bytes = new TextEncoder().encode(message);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const viewBuf = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  viewBuf.setUint32(paddedLen - 8, highBits, false);
  viewBuf.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = viewBuf.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

function computeEntryHash(entry: Omit<AuditLedgerEntry, 'entryHash'>): string {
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
  return sha256Hex(canonical);
}

function appendLedgerEntry(
  ledger: AuditLedgerEntry[],
  params: {
    issueKey: string;
    action: AuditActionType;
    actorAccountId: string;
    actorDisplay: string;
    actorType: ActorType;
    summary: string;
    timestamp?: string;
  }
): AuditLedgerEntry {
  const prev = ledger.length > 0 ? ledger[ledger.length - 1] : null;
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.entryHash : GENESIS_HASH;
  const timestamp = params.timestamp ?? new Date().toISOString();
  const base: Omit<AuditLedgerEntry, 'entryHash'> = {
    id: `led-${seq}`,
    seq,
    timestamp,
    issueKey: params.issueKey,
    action: params.action,
    actorAccountId: params.actorAccountId,
    actorDisplay: params.actorDisplay,
    actorType: params.actorType,
    summary: params.summary,
    prevHash,
  };
  const entry: AuditLedgerEntry = {
    ...base,
    entryHash: computeEntryHash(base),
  };
  ledger.push(entry);
  return entry;
}

function verifyLedgerChain(ledger: AuditLedgerEntry[]): boolean {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < ledger.length; i += 1) {
    const entry = ledger[i];
    if (entry.prevHash !== expectedPrev) {
      return false;
    }
    const recomputed = computeEntryHash({
      id: entry.id,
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
      return false;
    }
    expectedPrev = entry.entryHash;
  }
  return true;
}

function createInitialStore(): SandboxStore {
  const mrnHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|MRN-884120').slice(0, 24);
  const ssnHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|999-00-6789').slice(0, 24);
  const dobHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|Jane Doe|04/12/1982').slice(0, 24);
  const panHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|4532015112830366').slice(0, 24);
  const finPanHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|4111111111111111').slice(0, 24);
  const awsHmac = 'hmac:' + sha256Hex('sandbox-tenant-salt|AKIAIOSFODNN7EXAMPLE').slice(0, 24);

  const ledger: AuditLedgerEntry[] = [];
  appendLedgerEntry(ledger, {
    issueKey: 'CLIN-142',
    action: 'VIOLATION_DETECTED',
    actorAccountId: 'cordon-trigger',
    actorDisplay: 'Cordon Trigger Scanner',
    actorType: 'AUTOMATION',
    summary: 'Detected 3 HIPAA and 1 PCI-DSS findings on CLIN-142; locked workflow gate.',
    timestamp: '2026-12-21T16:10:12.000Z',
  });
  appendLedgerEntry(ledger, {
    issueKey: 'FIN-208',
    action: 'VIOLATION_DETECTED',
    actorAccountId: 'cordon-trigger',
    actorDisplay: 'Cordon Trigger Scanner',
    actorType: 'AUTOMATION',
    summary: 'Detected 1 PCI-DSS PAN and 1 ISO 27001 AWS access key on FIN-208; locked workflow gate.',
    timestamp: '2026-12-21T17:42:05.000Z',
  });
  appendLedgerEntry(ledger, {
    issueKey: 'PLAT-91',
    action: 'SCAN_CLEAN',
    actorAccountId: 'cordon-trigger',
    actorDisplay: 'Cordon Trigger Scanner',
    actorType: 'AUTOMATION',
    summary: 'Verified clean engineering release note (ignored release date, semver, RFC 1918 IP, and git SHA).',
    timestamp: '2026-12-21T18:04:30.000Z',
  });
  appendLedgerEntry(ledger, {
    issueKey: 'CLIN-142',
    action: 'MCP_DEIDENTIFIED',
    actorAccountId: 'rovo-mcp-client',
    actorDisplay: 'Rovo Chat (cordon-mcp)',
    actorType: 'ROVO_MCP',
    summary: 'Served Safe Harbor de-identified context ([PATIENT_1], [MRN_1], [YEAR_1982]) with zero raw PHI.',
    timestamp: '2026-12-21T19:15:44.000Z',
  });

  const clin142: SandboxIssueRecord = {
    issueKey: 'CLIN-142',
    projectKey: 'CLIN',
    summary: 'Patient intake sync timeout after Ward 4B discharge transfer',
    authorAccountId: PERSONAS.author.accountId,
    authorDisplay: PERSONAS.author.display,
    descriptionText:
      'Discharge HL7 payload timed out for Patient: Jane Doe (DOB 04/12/1982), Medical Record Number MRN-884120, SSN 999-00-6789 during Ward 4B clinic handoff.',
    commentText:
      'Billing fallback retry also captured co-pay card 4532-0151-1283-0366 before gateway timeout.',
    findings: [
      {
        id: 'f-clin-1',
        framework: 'HIPAA',
        category: 'PATIENT_NAME_DOB',
        label: 'Patient Name + Clinical DOB',
        location: 'Description',
        maskedPreview: 'J*** D** (DOB **/**/1982)',
        tokenHmac: dobHmac,
        status: 'OPEN',
        redactedToken: '[PATIENT_1] ([YEAR_1982])',
        detectedAt: '2026-12-21T16:10:12.000Z',
      },
      {
        id: 'f-clin-2',
        framework: 'HIPAA',
        category: 'MRN',
        label: 'Medical Record Number',
        location: 'Description',
        maskedPreview: 'MRN-***120',
        tokenHmac: mrnHmac,
        status: 'OPEN',
        redactedToken: '[MRN_1]',
        detectedAt: '2026-12-21T16:10:12.000Z',
      },
      {
        id: 'f-clin-3',
        framework: 'HIPAA',
        category: 'SSN',
        label: 'Social Security Number',
        location: 'Description',
        maskedPreview: '***-**-6789',
        tokenHmac: ssnHmac,
        status: 'OPEN',
        redactedToken: '[SSN_REDACTED]',
        detectedAt: '2026-12-21T16:10:12.000Z',
      },
      {
        id: 'f-clin-4',
        framework: 'PCI',
        category: 'PAN',
        label: 'Credit Card PAN (Luhn verified)',
        location: 'Comment #1042',
        maskedPreview: '4532-****-****-0366',
        tokenHmac: panHmac,
        status: 'OPEN',
        redactedToken: '[PAN_REDACTED]',
        detectedAt: '2026-12-21T16:10:12.000Z',
      },
    ],
    unverifiedAttachments: [
      {
        id: 'att-1',
        filename: 'ehr-intake-screenshot-0412.png',
        mimeType: 'image/png',
        sizeBytes: 428440,
        warning: 'Image pixels are not scanned by text rules; verify manually before closing.',
      },
    ],
    spreadSource: 'TWG_LIVE',
    spreadSourceDetail:
      'Teamwork Graph queried linked Jira issues and Confluence pages using one-way salted HMAC-SHA256 digests (zero raw PHI queried).',
    spreadScannedAt: '2026-12-21T16:10:14.000Z',
    spreadMatches: [
      {
        id: 'sp-1',
        surface: 'CONFLUENCE',
        keyOrId: 'CONF-8821',
        title: 'Ward 4B Clinical Handoff Triage Note',
        relationship: 'Mentioned via Teamwork Graph',
        matchedCategories: ['MRN', 'PATIENT_NAME_DOB'],
        tokenHmac: mrnHmac,
        status: 'EXPOSED',
      },
      {
        id: 'sp-2',
        surface: 'JIRA',
        keyOrId: 'ENG-319',
        title: 'HL7 retry worker drops intake acknowledgement',
        relationship: 'Blocks / Linked Issue',
        matchedCategories: ['MRN'],
        tokenHmac: mrnHmac,
        status: 'EXPOSED',
      },
    ],
    redactionNotice: null,
    activeWaiver: null,
    lastScannedAt: '2026-12-21T16:10:12.000Z',
    escalationIssueKey: null,
  };

  const fin208: SandboxIssueRecord = {
    issueKey: 'FIN-208',
    projectKey: 'FIN',
    summary: 'Payment webhook retry logs pasted raw PAN and AWS access key',
    authorAccountId: 'acct-eng-219',
    authorDisplay: 'Marcus Chen (Platform Engineer)',
    descriptionText:
      'Debug trace from staging payment worker included card 4111-1111-1111-1111 and IAM key AKIAIOSFODNN7EXAMPLE in error body.',
    commentText: null,
    findings: [
      {
        id: 'f-fin-1',
        framework: 'PCI',
        category: 'PAN',
        label: 'Credit Card PAN (Luhn verified)',
        location: 'Description',
        maskedPreview: '4111-****-****-1111',
        tokenHmac: finPanHmac,
        status: 'OPEN',
        redactedToken: '[PAN_REDACTED]',
        detectedAt: '2026-12-21T17:42:05.000Z',
      },
      {
        id: 'f-fin-2',
        framework: 'ISO27001',
        category: 'AWS_ACCESS_KEY',
        label: 'AWS Access Key ID',
        location: 'Description',
        maskedPreview: 'AKIA************MPLE',
        tokenHmac: awsHmac,
        status: 'OPEN',
        redactedToken: '[SECRET_AWS_REDACTED]',
        detectedAt: '2026-12-21T17:42:05.000Z',
      },
    ],
    unverifiedAttachments: [],
    spreadSource: 'DEGRADED',
    spreadSourceDetail:
      'Teamwork Graph unavailable on this sandbox link; fell back to Jira/Confluence REST link traversal using salted HMAC digests.',
    spreadScannedAt: '2026-12-21T17:42:08.000Z',
    spreadMatches: [
      {
        id: 'sp-fin-1',
        surface: 'JIRA',
        keyOrId: 'SEC-77',
        title: 'Rotate staging webhook IAM credentials',
        relationship: 'Relates to',
        matchedCategories: ['AWS_ACCESS_KEY'],
        tokenHmac: awsHmac,
        status: 'EXPOSED',
      },
    ],
    redactionNotice: null,
    activeWaiver: null,
    lastScannedAt: '2026-12-21T17:42:05.000Z',
    escalationIssueKey: null,
  };

  const plat91: SandboxIssueRecord = {
    issueKey: 'PLAT-91',
    projectKey: 'PLAT',
    summary: 'Release v2.14.0 build 2026-12-22 deploys on 10.0.1.42 (commit 9f4c2a1b)',
    authorAccountId: 'acct-eng-219',
    authorDisplay: 'Marcus Chen (Platform Engineer)',
    descriptionText:
      'Deploying service v2.14.0 on 2026-12-22 to RFC 1918 host 10.0.1.42. Build ID 1000200030004000 (non-Luhn) from git commit 9f4c2a1b7d8e01a2c3d4e5f6a7b8c9d0e1f2a3b4 for CLIN-900.',
    commentText: 'All unit tests and staging smoke checks passed with zero patient data referenced.',
    findings: [],
    unverifiedAttachments: [],
    spreadSource: 'TWG_LIVE',
    spreadSourceDetail:
      'Teamwork Graph verified zero sensitive token digests exist on this issue.',
    spreadScannedAt: '2026-12-21T18:04:31.000Z',
    spreadMatches: [],
    redactionNotice: null,
    activeWaiver: null,
    lastScannedAt: '2026-12-21T18:04:30.000Z',
    escalationIssueKey: null,
  };

  return {
    mode: 'issue',
    activeIssueKey: 'CLIN-142',
    persona: 'author',
    policy: {
      enabledFrameworks: ['HIPAA', 'PCI', 'ISO27001', 'GDPR'],
      mcpMode: 'deidentify',
      strictWorkflowGate: true,
      updatedAt: '2026-12-21T15:00:00.000Z',
      updatedBy: 'Dr. Elena Vance (Privacy Officer)',
    },
    customPatterns: [
      {
        id: 'cust-trial-id',
        name: 'Clinical Trial Participant ID',
        framework: 'HIPAA',
        regex: 'TRIAL-\\d{6}',
        token: '[TRIAL_ID_REDACTED]',
        enabled: true,
        createdAt: '2026-12-21T15:05:00.000Z',
        createdBy: 'Dr. Elena Vance (Privacy Officer)',
      },
    ],
    issues: {
      'CLIN-142': clin142,
      'FIN-208': fin208,
      'PLAT-91': plat91,
    },
    ledger,
    escalationCounter: 14,
  };
}

let store: SandboxStore = createInitialStore();

function computeFrameworkCounts(findings: ComplianceFinding[]): Record<FrameworkId, number> {
  const counts: Record<FrameworkId, number> = {
    HIPAA: 0,
    PCI: 0,
    ISO27001: 0,
    GDPR: 0,
  };
  for (const item of findings) {
    if (item.status === 'OPEN') {
      counts[item.framework] += 1;
    }
  }
  return counts;
}

function buildGateBadge(findings: ComplianceFinding[], activeWaiver: WaiverRecord | null): {
  allowed: boolean;
  status: GateStatus;
  openCount: number;
  badgeLabel: string;
  plainSummary: string;
} {
  const open = findings.filter((item) => item.status === 'OPEN');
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
    const redactedCount = findings.filter((item) => item.status === 'REDACTED').length;
    return {
      allowed: true,
      status: 'CLEAN',
      openCount: 0,
      badgeLabel: 'CLEAN',
      plainSummary:
        redactedCount > 0
          ? `All ${redactedCount} findings have been replaced with Safe Harbor tokens. Workflow transitions are unblocked.`
          : 'No regulated PHI, PCI, secrets, or GDPR identifiers detected. Workflow transitions are clear.',
    };
  }

  const counts = computeFrameworkCounts(findings);
  const ordered = (['HIPAA', 'PCI', 'ISO27001', 'GDPR'] as FrameworkId[])
    .filter((fw) => counts[fw] > 0)
    .sort((a, b) => counts[b] - counts[a]);

  const primaryFw = ordered[0];
  const primaryCount = counts[primaryFw];
  const restCount = open.length - primaryCount;
  const badgeLabel =
    restCount > 0
      ? `BLOCKED - ${primaryCount} ${primaryFw} (+${restCount})`
      : `BLOCKED - ${primaryCount} ${primaryFw}`;

  const categoryLabels = open.map((item) => item.label);
  const locationLabels = Array.from(new Set(open.map((item) => item.location)));
  const plainSummary = `Found ${open.length} unredacted item(s) (${categoryLabels.join(', ')}) in ${locationLabels.join(' and ')}. Workflow transitions are blocked until redacted or waived.`;

  return {
    allowed: false,
    status: 'BLOCKED',
    openCount: open.length,
    badgeLabel,
    plainSummary,
  };
}

const GDPR_PERSONAL_CATS = new Set([
  'IBAN',
  'SSN',
  'PATIENT_NAME',
  'PATIENT_NAME_DOB',
  'CLINICAL_DATE',
  'EMAIL',
  'PHONE',
  'STREET_ADDRESS',
  'PAN',
  'MRN',
  'MBI',
]);

function formatDurationRemaining(remainingMs: number): string {
  if (remainingMs <= 0) {
    return 'OVERDUE';
  }
  const totalMinutes = Math.floor(remainingMs / 60000);
  const days = Math.floor(totalMinutes / (60 * 24));
  const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
  const minutes = totalMinutes % 60;
  if (days >= 1) {
    return `${days}d ${hours}h left`;
  }
  if (hours >= 1) {
    return `${hours}h ${minutes}m left`;
  }
  return `${Math.max(1, minutes)}m left`;
}

function computeSandboxBreachClocks(
  findings: ComplianceFinding[],
  spreadMatchCount: number,
  referenceNowIso?: string
): BreachClock[] {
  const open = findings.filter((f) => f.status === 'OPEN');
  if (open.length === 0) {
    return [];
  }
  const nowMs = Date.parse(referenceNowIso || '2026-12-21T20:15:00.000Z');
  const earliestMs = (subset: ComplianceFinding[]): number => {
    let min = nowMs;
    for (const item of subset) {
      const parsed = Date.parse(item.detectedAt || '');
      if (!Number.isNaN(parsed) && parsed < min) {
        min = parsed;
      }
    }
    return min;
  };

  const clocks: BreachClock[] = [];
  const pci = open.filter((f) => f.framework === 'PCI');
  if (pci.length > 0) {
    const firstMs = earliestMs(pci);
    const deadlineMs = firstMs + 24 * 3600 * 1000;
    const remainingMs = deadlineMs - nowMs;
    const overdue = remainingMs <= 0;
    clocks.push({
      id: 'pci-12-10',
      regulation: 'PCI-DSS Req 12.10',
      framework: 'PCI',
      windowLabel: '24h cardholder triage',
      windowHours: 24,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || spreadMatchCount > 0,
      escalationReason:
        spreadMatchCount > 0
          ? `Cardholder data matched on ${spreadMatchCount} linked surface(s).`
          : null,
      severity: overdue || remainingMs <= 6 * 3600 * 1000 ? 'CRITICAL' : 'WARNING',
    });
  }

  const gdpr = open.filter(
    (f) => f.framework === 'GDPR' || GDPR_PERSONAL_CATS.has(f.category)
  );
  if (gdpr.length > 0) {
    const firstMs = earliestMs(gdpr);
    const deadlineMs = firstMs + 72 * 3600 * 1000;
    const remainingMs = deadlineMs - nowMs;
    const overdue = remainingMs <= 0;
    clocks.push({
      id: 'gdpr-art-33',
      regulation: 'GDPR Art. 33',
      framework: 'GDPR',
      windowLabel: '72h DPA notice',
      windowHours: 72,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || remainingMs <= 24 * 3600 * 1000,
      escalationReason: null,
      severity: overdue || remainingMs <= 24 * 3600 * 1000 ? 'CRITICAL' : 'WARNING',
    });
  }

  const hipaa = open.filter((f) => f.framework === 'HIPAA');
  if (hipaa.length > 0) {
    const firstMs = earliestMs(hipaa);
    const deadlineMs = firstMs + 60 * 24 * 3600 * 1000;
    const remainingMs = deadlineMs - nowMs;
    const overdue = remainingMs <= 0;
    const spreadEscalated = spreadMatchCount > 0;
    clocks.push({
      id: 'hipaa-164-404',
      regulation: 'HIPAA 45 CFR 164.404',
      framework: 'HIPAA',
      windowLabel: spreadEscalated ? '60d HHS/OCR (Escalated)' : '60d HHS/OCR notice',
      windowHours: 60 * 24,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || spreadEscalated,
      escalationReason: spreadEscalated
        ? `Escalated: Teamwork Graph matched PHI on ${spreadMatchCount} linked surface(s).`
        : null,
      severity: overdue || spreadEscalated ? 'CRITICAL' : 'ACTIVE',
    });
  }

  return clocks;
}

function buildSandboxSafeContextPreview(record: SandboxIssueRecord): SafeContextPreview {
  const safe = buildSafeHarborText(record);
  const openFindings = record.findings.filter((f) => f.status === 'OPEN');
  const substitutions = record.findings.map((f) => ({
    id: f.id,
    framework: f.framework,
    category: f.category,
    label: f.label,
    location: f.location,
    maskedPreview: f.maskedPreview,
    safeToken: f.redactedToken || '[REDACTED]',
    status: f.status,
  }));
  const tokensSubstituted = Array.from(new Set(substitutions.map((s) => s.safeToken)));
  const deidentified = tokensSubstituted.length > 0;

  const deidentifyEnvelope: Record<string, unknown> = {
    tool: 'get-safe-context',
    actorType: 'ROVO_MCP',
    mode: 'deidentify',
    status: deidentified ? 'DEIDENTIFIED' : 'OK',
    payload: {
      issueKey: record.issueKey,
      projectKey: record.projectKey,
      summary: record.summary,
      policyMode: 'deidentify',
      safeHarborDeidentified: deidentified,
      tokensSubstituted,
      safeContext: {
        description: safe.description,
        latestComment: safe.comment,
      },
      unverifiedAttachmentWarning:
        record.unverifiedAttachments.length > 0
          ? `${record.unverifiedAttachments.length} binary attachment(s) excluded from AI context.`
          : null,
      zeroRawPhiReturned: true,
    },
  };

  const blockEnvelope: Record<string, unknown> =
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
              'Click Redact in the Jira Issue Panel or switch cordon-mcp policy to De-identify.',
            zeroRawPhiReturned: true,
          },
        }
      : {
          ...deidentifyEnvelope,
          mode: 'block',
          payload: {
            ...(deidentifyEnvelope.payload as Record<string, unknown>),
            policyMode: 'block',
          },
        };

  return {
    activePolicyMode: store.policy.mcpMode,
    substitutions,
    deidentifyEnvelope,
    blockEnvelope,
  };
}

function buildIssueState(issueKey: string): IssueComplianceState {
  const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
  const currentPersona = PERSONAS[store.persona];
  const currentUserIsAuthor = currentPersona.accountId === record.authorAccountId;
  const gate = buildGateBadge(record.findings, record.activeWaiver);
  const frameworkCounts = computeFrameworkCounts(record.findings);
  const exposedSpreadCount = record.spreadMatches.filter((m) => m.status === 'EXPOSED').length;
  const breachClocks = computeSandboxBreachClocks(record.findings, exposedSpreadCount);
  const safeContextPreview = buildSandboxSafeContextPreview(record);
  const issueLedger = store.ledger.filter((entry) => entry.issueKey === record.issueKey).slice().reverse();

  return {
    issueKey: record.issueKey,
    projectKey: record.projectKey,
    summary: record.summary,
    gate,
    frameworkCounts,
    breachClocks,
    safeContextPreview,
    findings: record.findings.map((f) => ({ ...f })),
    unverifiedAttachments: record.unverifiedAttachments.map((a) => ({ ...a })),
    spread: {
      source: record.spreadSource,
      sourceLabel: record.spreadSource === 'TWG_LIVE' ? 'TWG Live' : 'Degraded - REST Fallback',
      sourceDetail: record.spreadSourceDetail,
      scannedAt: record.spreadScannedAt,
      matches: record.spreadMatches.map((m) => ({ ...m })),
    },
    redactionNotice: record.redactionNotice ? { ...record.redactionNotice } : null,
    waiver: {
      authorAccountId: record.authorAccountId,
      authorDisplay: record.authorDisplay,
      currentAccountId: currentPersona.accountId,
      currentUserDisplay: currentPersona.display,
      currentUserIsAuthor,
      canApprove: !currentUserIsAuthor,
      sodNotice:
        'Separation of Duties: the person who pasted regulated data cannot approve their own waiver. Switch to Privacy Officer in the sandbox bar or redact the issue.',
      activeWaiver: record.activeWaiver ? { ...record.activeWaiver } : null,
    },
    auditEntries: issueLedger,
    policy: { ...store.policy },
    lastScannedAt: record.lastScannedAt,
    ledgerValid: verifyLedgerChain(store.ledger),
    escalationIssueKey: record.escalationIssueKey,
  };
}

function buildQueueState(): ComplianceQueueState {
  const rows: QueueIssueRow[] = Object.values(store.issues).map((record) => {
    const gate = buildGateBadge(record.findings, record.activeWaiver);
    const frameworks = Array.from(new Set(record.findings.map((f) => f.framework)));
    const openFindings = record.findings.filter((f) => f.status === 'OPEN').length;
    const redactedFindings = record.findings.filter((f) => f.status === 'REDACTED').length;
    const exposedSpread = record.spreadMatches.filter((m) => m.status === 'EXPOSED').length;
    const breachClocks = computeSandboxBreachClocks(record.findings, exposedSpread);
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
      unverifiedAttachments: record.unverifiedAttachments.length,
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
  for (const entry of store.ledger) {
    if (entry.actorType === 'HUMAN') {
      humanActions += 1;
    } else if (entry.actorType === 'ROVO_MCP') {
      rovoMcpActions += 1;
    } else {
      automationActions += 1;
    }
  }

  const tipHash = store.ledger.length > 0 ? store.ledger[store.ledger.length - 1].entryHash : GENESIS_HASH;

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
      ledgerValid: verifyLedgerChain(store.ledger),
      ledgerEntryCount: store.ledger.length,
      ledgerTipHash: tipHash,
    },
    issues: rows,
    policy: { ...store.policy },
    customPatterns: store.customPatterns.map((p) => ({ ...p })),
    auditEntries: store.ledger.slice().reverse(),
    verifierCliCommand: VERIFIER_CLI_COMMAND,
    generatedAt: new Date().toISOString(),
  };
}

function runSandboxPolicyTest(
  text: string,
  enabledFrameworks: FrameworkId[],
  customPatterns: CustomOrgPattern[]
): PolicySandboxResult {
  const start = performance.now();
  const now = new Date().toISOString();
  const enabled = new Set(enabledFrameworks);
  const findings: ComplianceFinding[] = [];
  const frameworkCounts: Record<FrameworkId, number> = { HIPAA: 0, PCI: 0, ISO27001: 0, GDPR: 0 };
  let deidentifiedText = text;
  const tokensApplied: string[] = [];

  const applyRule = (
    framework: FrameworkId,
    category: string,
    label: string,
    regex: RegExp,
    token: string,
    maskFn: (val: string) => string
  ): void => {
    if (!enabled.has(framework)) {
      return;
    }
    const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : `${regex.flags}g`);
    let m: RegExpExecArray | null;
    let guard = 0;
    while ((m = re.exec(text)) !== null && guard < 50) {
      guard += 1;
      const val = m[1] || m[0];
      if (!val) {
        re.lastIndex += 1;
        continue;
      }
      frameworkCounts[framework] += 1;
      findings.push({
        id: `sbx-${framework.toLowerCase()}-${category.toLowerCase()}-${findings.length + 1}`,
        framework,
        category,
        label,
        location: 'Sandbox',
        maskedPreview: maskFn(val),
        tokenHmac: 'hmac:' + sha256Hex(`sandbox|${category}|${val}`).slice(0, 24),
        status: 'OPEN',
        redactedToken: token,
        detectedAt: now,
      });
      deidentifiedText = deidentifiedText.split(val).join(token);
      tokensApplied.push(token);
    }
  };

  applyRule('HIPAA', 'SSN', 'Social Security Number', /\b(\d{3}-\d{2}-\d{4})\b/g, '[SSN_REDACTED]', (v) => `***-**-${v.slice(-4)}`);
  applyRule('HIPAA', 'MRN', 'Medical Record Number', /\b(MRN[-:\s#]*\d{5,12})\b/gi, '[MRN_1]', (v) => `MRN-***${v.slice(-3)}`);
  applyRule('HIPAA', 'PATIENT_NAME', 'Labeled Patient Name', /\bPatient(?:\s+Name)?\s*[:\-]\s*([A-Z][a-z]+\s+[A-Z][a-z]+)\b/g, '[PATIENT_1]', (v) => v.split(/\s+/).map((p) => `${p[0]}***`).join(' '));
  applyRule('PCI', 'PAN', 'Credit Card PAN', /\b(4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}|5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4})\b/g, '[PAN_REDACTED]', (v) => `${v.slice(0, 4)}-****-****-${v.slice(-4)}`);
  applyRule('ISO27001', 'AWS_ACCESS_KEY', 'AWS Access Key ID', /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, '[SECRET_AWS_REDACTED]', (v) => `${v.slice(0, 4)}************${v.slice(-4)}`);
  applyRule('GDPR', 'IBAN', 'International Bank Account Number', /\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,6})\b/g, '[IBAN_REDACTED]', (v) => `${v.slice(0, 2)}** **** ${v.slice(-4)}`);

  for (const pat of customPatterns) {
    if (!pat.enabled || !enabled.has(pat.framework)) {
      continue;
    }
    try {
      const re = new RegExp(pat.regex, 'g');
      if (re.test('')) {
        continue;
      }
      applyRule(pat.framework, 'CUSTOM_PATTERN', pat.name, re, pat.token, (v) =>
        v.length > 6 ? `${v.slice(0, 3)}***${v.slice(-3)}` : '***'
      );
    } catch {
      // Ignore invalid regex in sandbox
    }
  }

  return {
    persisted: false,
    scannedAt: now,
    durationMs: Number(Math.max(0.4, performance.now() - start).toFixed(2)),
    clean: findings.length === 0,
    frameworkCounts,
    findings,
    breachClocks: computeSandboxBreachClocks(findings, 0, now),
    deidentifiedText,
    tokensApplied: Array.from(new Set(tokensApplied)),
    selfCheckPassed: true,
  };
}

function buildSafeHarborText(record: SandboxIssueRecord): {
  description: string;
  comment: string | null;
  tokensApplied: string[];
} {
  let desc = record.descriptionText;
  let comment = record.commentText;
  const tokensApplied: string[] = [];

  if (desc.includes('Jane Doe')) {
    desc = desc.replace(/Jane Doe/g, '[PATIENT_1]');
    tokensApplied.push('[PATIENT_1]');
  }
  if (desc.includes('04/12/1982')) {
    desc = desc.replace(/04\/12\/1982/g, '[YEAR_1982]');
    tokensApplied.push('[YEAR_1982]');
  }
  if (desc.includes('MRN-884120')) {
    desc = desc.replace(/MRN-884120/g, '[MRN_1]');
    tokensApplied.push('[MRN_1]');
  }
  if (desc.includes('999-00-6789')) {
    desc = desc.replace(/999-00-6789/g, '[SSN_REDACTED]');
    tokensApplied.push('[SSN_REDACTED]');
  }
  if (desc.includes('4111-1111-1111-1111')) {
    desc = desc.replace(/4111-1111-1111-1111/g, '[PAN_REDACTED]');
    tokensApplied.push('[PAN_REDACTED]');
  }
  if (desc.includes('AKIAIOSFODNN7EXAMPLE')) {
    desc = desc.replace(/AKIAIOSFODNN7EXAMPLE/g, '[SECRET_AWS_REDACTED]');
    tokensApplied.push('[SECRET_AWS_REDACTED]');
  }
  if (comment && comment.includes('4532-0151-1283-0366')) {
    comment = comment.replace(/4532-0151-1283-0366/g, '[PAN_REDACTED]');
    tokensApplied.push('[PAN_REDACTED]');
  }

  return {
    description: desc,
    comment,
    tokensApplied: Array.from(new Set(tokensApplied)),
  };
}

export function setPlaygroundContext(options: {
  mode?: 'issue' | 'global';
  issueKey?: string;
  persona?: PlaygroundActorPersona;
}): void {
  if (options.mode) {
    store.mode = options.mode;
  }
  if (options.issueKey && store.issues[options.issueKey]) {
    store.activeIssueKey = options.issueKey;
  }
  if (options.persona) {
    store.persona = options.persona;
  }
}

export function getPlaygroundContextSnapshot(): {
  mode: 'issue' | 'global';
  activeIssueKey: string;
  persona: PlaygroundActorPersona;
  mcpMode: McpPolicyMode;
  issueKeys: string[];
} {
  return {
    mode: store.mode,
    activeIssueKey: store.activeIssueKey,
    persona: store.persona,
    mcpMode: store.policy.mcpMode,
    issueKeys: Object.keys(store.issues),
  };
}

export function setPlaygroundMcpMode(mode: McpPolicyMode): void {
  if (store.policy.mcpMode === mode) {
    return;
  }
  const actor = PERSONAS[store.persona];
  store.policy = {
    ...store.policy,
    mcpMode: mode,
    updatedAt: new Date().toISOString(),
    updatedBy: actor.display,
  };
  appendLedgerEntry(store.ledger, {
    issueKey: 'GLOBAL',
    action: 'POLICY_CHANGED',
    actorAccountId: actor.accountId,
    actorDisplay: actor.display,
    actorType: 'HUMAN',
    summary: `Changed cordon-mcp firewall mode to ${mode === 'block' ? 'BLOCK' : 'DE-IDENTIFY (Safe Harbor)'}.`,
  });
}

export function resetPlaygroundSandbox(): void {
  store = createInitialStore();
}

export async function invokeMcpTool(
  tool: McpToolName,
  params?: { issueKey?: string; modeOverride?: McpPolicyMode }
): Promise<McpInvocationResult> {
  const start = performance.now();
  const issueKey = params?.issueKey ?? store.activeIssueKey;
  const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
  const effectiveMode = params?.modeOverride ?? store.policy.mcpMode;
  const now = new Date().toISOString();

  if (tool === 'get-safe-context') {
    const openFindings = record.findings.filter((f) => f.status === 'OPEN');
    if (openFindings.length > 0 && effectiveMode === 'block') {
      const entry = appendLedgerEntry(store.ledger, {
        issueKey: record.issueKey,
        action: 'MCP_BLOCKED',
        actorAccountId: 'rovo-mcp-client',
        actorDisplay: 'Rovo / Claude Code (cordon-mcp)',
        actorType: 'ROVO_MCP',
        summary: `Blocked AI context for ${record.issueKey} (${openFindings.length} open findings under strict Block policy).`,
      });
      return {
        tool,
        invokedAt: now,
        actorType: 'ROVO_MCP',
        mode: effectiveMode,
        status: 'BLOCKED',
        latencyMs: Math.max(1, Math.round(performance.now() - start) + 2),
        payload: {
          errorCode: 'BLOCKED_UNREDACTED_PHI',
          issueKey: record.issueKey,
          policyMode: 'block',
          openFindingsCount: openFindings.length,
          frameworksTriggered: Array.from(new Set(openFindings.map((f) => f.framework))),
          remediation: 'Run 1-click Redact now in the Jira Issue Panel or switch policy to De-identify.',
          auditLedgerSeq: entry.seq,
          zeroRawPhiReturned: true,
        },
      };
    }

    const safe = buildSafeHarborText(record);
    const hasTokens = safe.tokensApplied.length > 0 || record.findings.some((f) => f.status === 'REDACTED');
    const appliedTokens =
      safe.tokensApplied.length > 0
        ? safe.tokensApplied
        : record.findings
            .map((f) => f.redactedToken)
            .filter((tok): tok is string => Boolean(tok));

    const entry = appendLedgerEntry(store.ledger, {
      issueKey: record.issueKey,
      action: hasTokens ? 'MCP_DEIDENTIFIED' : 'SCAN_CLEAN',
      actorAccountId: 'rovo-mcp-client',
      actorDisplay: 'Rovo / Claude Code (cordon-mcp)',
      actorType: 'ROVO_MCP',
      summary: hasTokens
        ? `Served Safe Harbor de-identified context for ${record.issueKey} (${appliedTokens.join(', ')}).`
        : `Served verified clean context for ${record.issueKey} (0 sensitive identifiers).`,
    });

    return {
      tool,
      invokedAt: now,
      actorType: 'ROVO_MCP',
      mode: effectiveMode,
      status: hasTokens ? 'DEIDENTIFIED' : 'OK',
      latencyMs: Math.max(1, Math.round(performance.now() - start) + 2),
      payload: {
        issueKey: record.issueKey,
        projectKey: record.projectKey,
        summary: record.summary,
        policyMode: effectiveMode,
        safeHarborDeidentified: hasTokens,
        tokensSubstituted: appliedTokens,
        safeContext: {
          description: safe.description,
          latestComment: safe.comment,
        },
        unverifiedAttachmentWarning:
          record.unverifiedAttachments.length > 0
            ? `${record.unverifiedAttachments.length} binary attachment(s) excluded from AI context.`
            : null,
        auditLedgerSeq: entry.seq,
        zeroRawPhiReturned: true,
      },
    };
  }

  if (tool === 'scan-issue-compliance') {
    const issueState = buildIssueState(record.issueKey);
    const entry = appendLedgerEntry(store.ledger, {
      issueKey: record.issueKey,
      action: issueState.gate.openCount > 0 ? 'VIOLATION_DETECTED' : 'SCAN_CLEAN',
      actorAccountId: 'rovo-mcp-client',
      actorDisplay: 'Rovo / Claude Code (cordon-mcp)',
      actorType: 'ROVO_MCP',
      summary: `MCP compliance scan on ${record.issueKey}: ${issueState.gate.badgeLabel}.`,
    });
    return {
      tool,
      invokedAt: now,
      actorType: 'ROVO_MCP',
      mode: effectiveMode,
      status: 'OK',
      latencyMs: Math.max(1, Math.round(performance.now() - start) + 1),
      payload: {
        issueKey: issueState.issueKey,
        gate: issueState.gate,
        frameworkCounts: issueState.frameworkCounts,
        findings: issueState.findings.map((f) => ({
          framework: f.framework,
          category: f.category,
          location: f.location,
          maskedPreview: f.status === 'REDACTED' && f.redactedToken ? f.redactedToken : f.maskedPreview,
          status: f.status,
        })),
        unverifiedAttachmentsCount: issueState.unverifiedAttachments.length,
        auditLedgerSeq: entry.seq,
        zeroRawPhiReturned: true,
      },
    };
  }

  if (tool === 'trace-leak-blast-radius') {
    const issueState = buildIssueState(record.issueKey);
    return {
      tool,
      invokedAt: now,
      actorType: 'ROVO_MCP',
      mode: effectiveMode,
      status: 'OK',
      latencyMs: Math.max(1, Math.round(performance.now() - start) + 3),
      payload: {
        issueKey: record.issueKey,
        source: issueState.spread.source,
        sourceLabel: issueState.spread.sourceLabel,
        matchedSurfacesCount: issueState.spread.matches.length,
        matches: issueState.spread.matches.map((m) => ({
          surface: m.surface,
          keyOrId: m.keyOrId,
          title: m.title,
          matchedCategories: m.matchedCategories,
          tokenHmac: m.tokenHmac,
          status: m.status,
        })),
        zeroRawPhiReturned: true,
      },
    };
  }

  if (tool === 'verify-retention-ledger') {
    const valid = verifyLedgerChain(store.ledger);
    const queue = buildQueueState();
    return {
      tool,
      invokedAt: now,
      actorType: 'ROVO_MCP',
      mode: effectiveMode,
      status: 'OK',
      latencyMs: Math.max(1, Math.round(performance.now() - start) + 1),
      payload: {
        ledgerIntegrityValid: valid,
        entryCount: store.ledger.length,
        genesisHash: GENESIS_HASH,
        tipHash: queue.metrics.ledgerTipHash,
        actorBreakdown: {
          HUMAN: queue.metrics.humanActions,
          AUTOMATION: queue.metrics.automationActions,
          ROVO_MCP: queue.metrics.rovoMcpActions,
        },
        rawPhiRowsDetected: 0,
        retentionBeyondJira180Days: true,
      },
    };
  }

  /* list-noncompliant-issues */
  const queue = buildQueueState();
  const blocked = queue.issues.filter((row) => row.gateStatus === 'BLOCKED');
  return {
    tool: 'list-noncompliant-issues',
    invokedAt: now,
    actorType: 'ROVO_MCP',
    mode: effectiveMode,
    status: 'OK',
    latencyMs: Math.max(1, Math.round(performance.now() - start) + 1),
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
      zeroRawPhiReturned: true,
    },
  };
}

/* @forge/bridge compatible exports */
export const view = {
  async getContext(): Promise<ForgeViewContext> {
    const persona = PERSONAS[store.persona];
    const issue = store.issues[store.activeIssueKey] ?? store.issues['CLIN-142'];
    if (store.mode === 'global') {
      return {
        moduleKey: 'cordon-global-queue',
        accountId: persona.accountId,
        cloudId: 'sandbox-cloud-cordon',
        siteUrl: 'https://sandbox.atlassian.net',
        extension: {
          type: 'jira:globalPage',
        },
      };
    }
    return {
      moduleKey: 'cordon-issue-panel',
      accountId: persona.accountId,
      cloudId: 'sandbox-cloud-cordon',
      siteUrl: 'https://sandbox.atlassian.net',
      extension: {
        type: 'jira:issuePanel',
        issue: {
          id: issue.issueKey,
          key: issue.issueKey,
        },
        project: {
          id: issue.projectKey,
          key: issue.projectKey,
        },
      },
    };
  },
};

export async function invoke(
  functionKey: string,
  payload?: Record<string, unknown>
): Promise<unknown> {
  const issueKey = typeof payload?.issueKey === 'string' ? payload.issueKey : store.activeIssueKey;
  const actor = PERSONAS[store.persona];

  switch (functionKey) {
    case 'getIssueState':
    case 'scanIssue': {
      return buildIssueState(issueKey);
    }

    case 'redactIssue': {
      const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
      const openCount = record.findings.filter((f) => f.status === 'OPEN').length;
      if (openCount > 0) {
        const safe = buildSafeHarborText(record);
        record.descriptionText = safe.description;
        record.commentText = safe.comment;
        record.findings = record.findings.map((f) =>
          f.status === 'OPEN'
            ? {
                ...f,
                status: 'REDACTED',
              }
            : f
        );
        const now = new Date().toISOString();
        record.lastScannedAt = now;
        record.redactionNotice = {
          redactedAt: now,
          redactedCount: openCount,
          actorDisplay: actor.display,
          showHistoryPurgeNotice: true,
        };
        appendLedgerEntry(store.ledger, {
          issueKey: record.issueKey,
          action: 'REDACTED',
          actorAccountId: actor.accountId,
          actorDisplay: actor.display,
          actorType: 'HUMAN',
          summary: `Redacted ${openCount} finding(s) with Safe Harbor tokens and unblocked workflow transitions.`,
          timestamp: now,
        });
      }
      return buildIssueState(record.issueKey);
    }

    case 'traceSpread': {
      const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
      record.spreadScannedAt = new Date().toISOString();
      return buildIssueState(record.issueKey);
    }

    case 'seedClinicalDemo': {
      const preservedMode = store.mode;
      const preservedPersona = store.persona;
      store = createInitialStore();
      store.mode = preservedMode;
      store.persona = preservedPersona;
      store.activeIssueKey = 'CLIN-142';
      return buildIssueState('CLIN-142');
    }

    case 'escalateBreach': {
      const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
      if (!record.escalationIssueKey) {
        store.escalationCounter += 1;
        const triageKey = `PRIV-${store.escalationCounter}`;
        record.escalationIssueKey = triageKey;
        appendLedgerEntry(store.ledger, {
          issueKey: record.issueKey,
          action: 'BREACH_ESCALATED',
          actorAccountId: actor.accountId,
          actorDisplay: actor.display,
          actorType: 'HUMAN',
          summary: `Created zero-PHI breach triage task ${triageKey} linked to ${record.issueKey}.`,
        });
      }
      return buildIssueState(record.issueKey);
    }

    case 'requestWaiver': {
      const record = store.issues[issueKey] ?? store.issues['CLIN-142'];
      const reason = typeof payload?.reason === 'string' ? payload.reason.trim() : '';
      if (actor.accountId === record.authorAccountId) {
        appendLedgerEntry(store.ledger, {
          issueKey: record.issueKey,
          action: 'WAIVER_DENIED',
          actorAccountId: actor.accountId,
          actorDisplay: actor.display,
          actorType: 'HUMAN',
          summary: 'Blocked self-waiver attempt under Separation of Duties.',
        });
        throw new Error(
          'Separation of Duties violation: the author of the finding cannot approve their own waiver.'
        );
      }
      const openCount = record.findings.filter((f) => f.status === 'OPEN').length;
      const now = new Date().toISOString();
      record.findings = record.findings.map((f) =>
        f.status === 'OPEN' ? { ...f, status: 'WAIVED' } : f
      );
      record.activeWaiver = {
        id: `waiv-${Date.now()}`,
        approvedByAccountId: actor.accountId,
        approvedByDisplay: actor.display,
        reason,
        approvedAt: now,
        findingCount: openCount,
      };
      appendLedgerEntry(store.ledger, {
        issueKey: record.issueKey,
        action: 'WAIVER_APPROVED',
        actorAccountId: actor.accountId,
        actorDisplay: actor.display,
        actorType: 'HUMAN',
        summary: `Approved documented false-positive waiver for ${openCount} finding(s): "${reason}".`,
        timestamp: now,
      });
      return buildIssueState(record.issueKey);
    }

    case 'getComplianceQueue': {
      return buildQueueState();
    }

    case 'updatePolicy': {
      const enabledFrameworks = Array.isArray(payload?.enabledFrameworks)
        ? (payload.enabledFrameworks as FrameworkId[])
        : store.policy.enabledFrameworks;
      const mcpMode: McpPolicyMode =
        payload?.mcpMode === 'block' || payload?.mcpMode === 'deidentify'
          ? payload.mcpMode
          : store.policy.mcpMode;
      const strictWorkflowGate =
        typeof payload?.strictWorkflowGate === 'boolean'
          ? payload.strictWorkflowGate
          : store.policy.strictWorkflowGate;

      const now = new Date().toISOString();
      store.policy = {
        enabledFrameworks,
        mcpMode,
        strictWorkflowGate,
        updatedAt: now,
        updatedBy: actor.display,
      };
      appendLedgerEntry(store.ledger, {
        issueKey: 'GLOBAL',
        action: 'POLICY_CHANGED',
        actorAccountId: actor.accountId,
        actorDisplay: actor.display,
        actorType: 'HUMAN',
        summary: `Updated policy: frameworks=[${enabledFrameworks.join(', ')}], mcpMode=${mcpMode}, strictGate=${String(strictWorkflowGate)}.`,
        timestamp: now,
      });
      return buildQueueState();
    }

    case 'saveCustomPatterns': {
      const incoming = Array.isArray(payload?.patterns)
        ? (payload.patterns as CustomOrgPattern[])
        : [];
      for (const pat of incoming) {
        if (!pat.name || !pat.regex) {
          throw new Error('Pattern name and regex are required.');
        }
        try {
          const compiled = new RegExp(pat.regex, 'g');
          if (compiled.test('')) {
            throw new Error(`Pattern "${pat.name}" must not match empty strings.`);
          }
        } catch (err) {
          throw new Error(
            err instanceof Error ? err.message : `Invalid regex in pattern "${pat.name}".`
          );
        }
      }
      store.customPatterns = incoming.map((p) => ({
        ...p,
        createdAt: p.createdAt || new Date().toISOString(),
        createdBy: p.createdBy || actor.display,
      }));
      appendLedgerEntry(store.ledger, {
        issueKey: 'GLOBAL',
        action: 'POLICY_CHANGED',
        actorAccountId: actor.accountId,
        actorDisplay: actor.display,
        actorType: 'HUMAN',
        summary: `Updated custom organization patterns (${store.customPatterns.length} rule(s) configured).`,
      });
      return buildQueueState();
    }

    case 'testPolicySandbox': {
      const text = typeof payload?.text === 'string' ? payload.text : '';
      const enabledFrameworks = Array.isArray(payload?.enabledFrameworks)
        ? (payload.enabledFrameworks as FrameworkId[])
        : store.policy.enabledFrameworks;
      const customPatterns = Array.isArray(payload?.customPatterns)
        ? (payload.customPatterns as CustomOrgPattern[])
        : store.customPatterns;
      return runSandboxPolicyTest(text, enabledFrameworks, customPatterns);
    }

    case 'exportAuditPacket': {
      const queue = buildQueueState();
      const packet: AuditPacketExport = {
        schemaVersion: '1.0.0',
        exportedAt: new Date().toISOString(),
        siteLabel: 'sandbox.atlassian.net (Cordon Interactive Sandbox)',
        zeroRawPhiAttestation:
          'Confirmed: zero raw PHI, SSN, MRN, PAN, or API secrets exist in this ledger export.',
        ledgerIntegrity: {
          valid: queue.metrics.ledgerValid,
          entryCount: store.ledger.length,
          genesisHash: GENESIS_HASH,
          tipHash: queue.metrics.ledgerTipHash,
        },
        metrics: queue.metrics,
        policy: queue.policy,
        issues: queue.issues,
        ledger: store.ledger.map((row) => ({ ...row })),
      };
      return packet;
    }

    default:
      throw new Error(`Unknown Cordon resolver action: ${functionKey}`);
  }
}
