import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  ALL_FRAMEWORKS,
  computeBreachClocks,
  deidentifyText,
  extractAdfText,
  hmacToken,
  isLuhnValid,
  isValidDeaNumber,
  isValidIban,
  isValidSsnParts,
  maskPreview,
  redactAdfDocument,
  scanText,
  validateCustomPattern,
} from '../src/detector.js';
import {
  GENESIS_HASH,
  SQL_DDL_STATEMENTS,
  createVault,
  verifyLedgerChain,
} from '../src/vault.js';
import { scanBlastRadius } from '../src/twg.js';
import {
  exportAuditPacket,
  getComplianceQueue,
  getIssueCompliance,
  getIssueContextProperties,
  getSafeContextAction,
  listNoncompliantIssuesAction,
  onIssueUpdated,
  openBreachTriageTask,
  redactIssueNow,
  saveCustomOrgPatterns,
  saveProjectPolicy,
  saveWaiver,
  scanIssueComplianceAction,
  seedClinicalDemo,
  testPolicySandbox,
  traceLeakBlastRadiusAction,
  traceLeakSpread,
  validateComplianceGate,
  verifyRetentionLedgerAction,
} from '../src/index.js';
import { verifyAuditPacket } from '../scripts/verify-audit-packet.mjs';
import { runBenchmark } from '../benchmarks/run-benchmark.mjs';

function routeToString(routeArg) {
  if (typeof routeArg === 'string') {
    return routeArg;
  }
  if (routeArg && typeof routeArg.value === 'string') {
    return routeArg.value;
  }
  if (routeArg && typeof routeArg.value_ === 'string') {
    return routeArg.value_;
  }
  return String(routeArg ?? '');
}

function makeAdf(text) {
  return {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'paragraph',
        content: [{ type: 'text', text }],
      },
    ],
  };
}

function createMockForgeApi({
  issues = {},
  confluencePages = {},
  currentUser = { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
  twgResponse = null,
  twgShouldFail = false,
  failJiraFetch = false,
} = {}) {
  const calls = [];
  const stateIssues = structuredClone(issues);

  const requestJira = async (routeArg, init = {}) => {
    const url = routeToString(routeArg);
    const method = (init.method || 'GET').toUpperCase();
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : init.body;
    calls.push({ surface: 'JIRA', method, url, body });

    if (url.includes('/rest/api/3/myself')) {
      return { ok: true, status: 200, json: async () => currentUser };
    }

    if (failJiraFetch && method === 'GET' && url.includes('/rest/api/3/issue/')) {
      return { ok: false, status: 503, json: async () => ({ errorMessages: ['Service unavailable'] }) };
    }

    const propMatch = /\/rest\/api\/3\/issue\/([^/?]+)\/properties\/([^/?]+)/.exec(url);
    if (propMatch && method === 'PUT') {
      return { ok: true, status: 200, json: async () => ({}) };
    }

    const remoteMatch = /\/rest\/api\/3\/issue\/([^/?]+)\/remotelink/.exec(url);
    if (remoteMatch && method === 'GET') {
      const issue = stateIssues[remoteMatch[1]];
      return { ok: true, status: 200, json: async () => issue?.remotelinks || [] };
    }

    const commentPutMatch = /\/rest\/api\/3\/issue\/([^/?]+)\/comment\/([^/?]+)/.exec(url);
    if (commentPutMatch && method === 'PUT') {
      const issue = stateIssues[commentPutMatch[1]];
      const comment = (issue?.fields?.comment?.comments || []).find(
        (c) => String(c.id) === commentPutMatch[2]
      );
      if (comment && body?.body) {
        comment.body = body.body;
      }
      return { ok: true, status: 200, json: async () => comment || {} };
    }

    if (url.endsWith('/rest/api/3/issue') && method === 'POST') {
      const newKey = `PRIV-${Object.keys(stateIssues).length + 100}`;
      stateIssues[newKey] = {
        id: String(10000 + Object.keys(stateIssues).length),
        key: newKey,
        fields: body?.fields || {},
      };
      return { ok: true, status: 201, json: async () => ({ id: stateIssues[newKey].id, key: newKey }) };
    }

    if (url.endsWith('/rest/api/3/issueLink') && method === 'POST') {
      return { ok: true, status: 201, json: async () => ({}) };
    }

    const issueMatch = /\/rest\/api\/3\/issue\/([^/?]+)/.exec(url);
    if (issueMatch) {
      const key = issueMatch[1];
      const issue = stateIssues[key];
      if (!issue) {
        return { ok: false, status: 404, json: async () => ({ errorMessages: ['Not found'] }) };
      }
      if (method === 'PUT') {
        if (body?.fields?.summary !== undefined) {
          issue.fields.summary = body.fields.summary;
        }
        if (body?.fields?.description !== undefined) {
          issue.fields.description = body.fields.description;
        }
        return { ok: true, status: 204, json: async () => ({}) };
      }
      return { ok: true, status: 200, json: async () => structuredClone(issue) };
    }

    return { ok: false, status: 404, json: async () => ({}) };
  };

  const requestConfluence = async (routeArg) => {
    const url = routeToString(routeArg);
    calls.push({ surface: 'CONFLUENCE', method: 'GET', url });

    if (url.includes('/wiki/rest/api/content/search')) {
      const results = Object.values(confluencePages);
      return { ok: true, status: 200, json: async () => ({ results }) };
    }

    const pageMatch = /\/wiki\/rest\/api\/content\/([^/?]+)/.exec(url);
    if (pageMatch) {
      const page = confluencePages[pageMatch[1]];
      if (!page) {
        return { ok: false, status: 404, json: async () => ({}) };
      }
      return { ok: true, status: 200, json: async () => structuredClone(page) };
    }

    return { ok: false, status: 404, json: async () => ({}) };
  };

  const requestTeamworkGraph = async (payload) => {
    calls.push({ surface: 'TWG', method: 'POST', payload });
    if (twgShouldFail || !twgResponse) {
      throw new Error('Teamwork Graph unavailable in test');
    }
    return { ok: true, status: 200, json: async () => twgResponse };
  };

  const actorClient = {
    requestJira,
    requestConfluence,
    requestTeamworkGraph,
  };

  return {
    asUser: () => actorClient,
    asApp: () => actorClient,
    calls,
    stateIssues,
  };
}

describe('1. Detector: HIPAA, PCI-DSS, ISO 27001, GDPR & False-Positive Guards', () => {
  it('validates SSN area/group/serial rules strictly', () => {
    assert.equal(isValidSsnParts('078', '05', '1120'), true);
    assert.equal(isValidSsnParts('000', '12', '3456'), false);
    assert.equal(isValidSsnParts('666', '45', '6789'), false);
    assert.equal(isValidSsnParts('900', '12', '3456'), false);
    assert.equal(isValidSsnParts('123', '00', '4567'), false);
    assert.equal(isValidSsnParts('123', '45', '0000'), false);

    const validScan = scanText('Patient intake SSN 078-05-1120 failed lookup.');
    assert.equal(validScan.findings.some((f) => f.category === 'SSN' && f.framework === 'HIPAA'), true);

    const invalidScan = scanText('Fixtures: 000-12-3456, 666-45-6789, 999-00-6789, 123-00-4567, 123-45-0000');
    assert.equal(invalidScan.findings.length, 0);
  });

  it('detects all HIPAA 18 Safe Harbor identifiers (MRN, MBI, DEA, clinical DOB, phone, email, address, patient name, ICD-10)', () => {
    assert.equal(isValidDeaNumber('AB1234563'), true);
    assert.equal(isValidDeaNumber('AB1234569'), false);

    const clinicalNote = [
      'Patient: Jane Doe (DOB 04/12/1982), MRN-884120, Medical Record #442901.',
      'Medicare MBI 1EG4-TE5-MK72, Prescriber DEA AB1234563, Diagnosis: E11.9.',
      'Phone (415) 555-0192, Email jane.doe@clinicmail.org, Address 742 Evergreen Terrace, Apt 4B, Springfield, IL 62704.',
    ].join(' ');

    const res = scanText(clinicalNote);
    const categories = new Set(res.findings.map((f) => f.category));

    for (const expected of [
      'PATIENT_NAME',
      'CLINICAL_DATE',
      'MRN',
      'MBI',
      'DEA',
      'ICD10',
      'PHONE',
      'EMAIL',
      'STREET_ADDRESS',
    ]) {
      assert.equal(categories.has(expected), true, `Expected HIPAA category ${expected} to be detected`);
    }
  });

  it('detects Luhn-valid PCI PANs and CVV with card context while rejecting non-Luhn 16-digit build IDs', () => {
    assert.equal(isLuhnValid('4532015112830366'), true);
    assert.equal(isLuhnValid('4532015112830367'), false);

    const cardScan = scanText('Co-pay Visa 4532-0151-1283-0366 CVV: 842 and Amex 3782 822463 10005.');
    const cats = cardScan.findings.map((f) => f.category);
    assert.equal(cats.filter((c) => c === 'PAN').length, 2);
    assert.equal(cats.filter((c) => c === 'CVV').length, 1);

    const buildIdScan = scanText('Build ID 4532015112830367 and artifact 1000200030004000 passed CI.');
    assert.equal(buildIdScan.findings.length, 0);
  });

  it('detects ISO 27001 / SOC 2 secrets (AWS, GitHub, Stripe, PEM, JWT, DB URI)', () => {
    const secretsText = [
      'AWS=AKIAIOSFODNN7EXAMPLE',
      'GH1=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
      'GH2=github_pat_11AAAAAA0123456789_abcdefghijklmnopqrstuv',
      `STRIPE=${'sk_' + 'live_51N9xAbCdEfGhIjKlMnOpQrStUvWxYz01'}`,
      'JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      'DB=postgresql://admin:Sup3rS3cr3tPass@db-prod.clinic.example.com:5432/app',
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----',
    ].join('\n');

    const res = scanText(secretsText);
    const categories = new Set(res.findings.map((f) => f.category));
    for (const expected of [
      'AWS_ACCESS_KEY',
      'GITHUB_TOKEN',
      'STRIPE_KEY',
      'JWT_TOKEN',
      'DB_CONN_STRING',
      'PEM_PRIVATE_KEY',
    ]) {
      assert.equal(categories.has(expected), true, `Expected secret category ${expected}`);
    }
    // DB connection string must NOT falsely double-match as EMAIL
    assert.equal(categories.has('EMAIL'), false);
  });

  it('validates GDPR IBANs strictly with ISO 13616 mod-97 checksum', () => {
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
    assert.equal(isValidIban('GB29 NWBK 6016 1331 9268 19'), true);
    assert.equal(isValidIban('DE00 3704 0044 0532 0130 00'), false);

    const valid = scanText('SEPA transfer IBAN DE89 3704 0044 0532 0130 00.');
    assert.equal(valid.findings.some((f) => f.framework === 'GDPR' && f.category === 'IBAN'), true);

    const invalid = scanText('Corrupted IBAN DE00 3704 0044 0532 0130 00.');
    assert.equal(invalid.findings.length, 0);
  });

  it('normalizes Unicode zero-width and fullwidth obfuscation and matches canonical HMAC digests', () => {
    const secret = 'test-tenant-hmac-secret-value';
    const cleanText = 'Card 4532-0151-1283-0366 and SSN 078-05-1120';
    const obfuscatedText =
      'Card \uFF14\uFF15\uFF13\uFF12\u200B-\uFF10\uFF11\uFF15\uFF11-\uFF11\uFF12\uFF18\uFF13-\uFF10\uFF13\uFF16\uFF16 and SSN 078\u200B\u201005\u200B\u20101120';

    const cleanRes = scanText(cleanText, { tenantSecret: secret });
    const obfRes = scanText(obfuscatedText, { tenantSecret: secret });

    assert.equal(cleanRes.findings.length, 2);
    assert.equal(obfRes.findings.length, 2);
    assert.equal(
      cleanRes.findings.find((f) => f.category === 'PAN').tokenHmac,
      obfRes.findings.find((f) => f.category === 'PAN').tokenHmac
    );
    assert.equal(
      cleanRes.findings.find((f) => f.category === 'SSN').tokenHmac,
      obfRes.findings.find((f) => f.category === 'SSN').tokenHmac
    );
    assert.equal(
      hmacToken('4532-0151-1283-0366', secret, 'PAN'),
      hmacToken('4532 0151 1283 0366', secret, 'PAN')
    );
  });

  it('enforces false-positive guards on Jira keys, semver, git SHAs, RFC 1918 IPs, and release dates', () => {
    const cleanEng = [
      'Deploying CLIN-142 and MED-4092 in release v2.14.0 (SDK 12.4.89) on 2026-12-22.',
      'Host 10.0.1.42 and 192.168.1.50 running commit 9f4c2a1b7d8e01a2c3d4e5f6a7b8c9d0e1f2a3b4.',
      'Build 4532015112830367 verified by noreply@github.com; reviewed by Marcus Chen.',
    ].join(' ');

    const res = scanText(cleanEng);
    assert.equal(res.clean, true);
    assert.equal(res.findings.length, 0);
  });

  it('never generates a maskPreview that re-triggers scanText', () => {
    const samples = [
      ['078-05-1120', 'SSN'],
      ['MRN-884120', 'MRN'],
      ['4532-0151-1283-0366', 'PAN'],
      ['AKIAIOSFODNN7EXAMPLE', 'AWS_ACCESS_KEY'],
      ['ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789', 'GITHUB_TOKEN'],
      ['sk_' + 'live_51N9xAbCdEfGhIjKlMnOpQrStUvWxYz01', 'STRIPE_KEY'],
      ['DE89 3704 0044 0532 0130 00', 'IBAN'],
      ['jane.doe@clinicmail.org', 'EMAIL'],
      ['postgresql://admin:Sup3rS3cr3t@db.prod.io:5432/app', 'DB_CONN_STRING'],
    ];
    for (const [raw, cat] of samples) {
      const preview = maskPreview(raw, cat);
      const rescan = scanText(preview);
      assert.equal(rescan.findings.length, 0, `Masked preview for ${cat} (${preview}) must not re-trigger detector`);
    }
  });
});

describe('2. Safe Harbor De-identification, ADF Redaction & Fail-Closed Self-Check', () => {
  it('deterministically de-identifies text and passes post-redaction self-check', () => {
    const input =
      'Patient: Jane Doe (DOB 04/12/1982), MRN-884120, SSN 078-05-1120. Repeat for Patient: Jane Doe and MRN-884120.';
    const res = deidentifyText(input);

    assert.equal(res.selfCheckPassed, true);
    assert.equal(res.failedClosed, false);
    assert.equal(res.redactedText.includes('Jane Doe'), false);
    assert.equal(res.redactedText.includes('04/12/1982'), false);
    assert.equal(res.redactedText.includes('MRN-884120'), false);
    assert.equal(res.redactedText.includes('078-05-1120'), false);
    assert.equal(res.redactedText.includes('[PATIENT_1]'), true);
    assert.equal(res.redactedText.includes('[YEAR_1982]'), true);
    assert.equal(res.redactedText.includes('[MRN_1]'), true);
    assert.equal(res.redactedText.includes('[SSN_REDACTED]'), true);
    // Same patient and MRN get the same deterministic token across repeats
    assert.equal(res.redactedText.includes('[PATIENT_2]'), false);
    assert.equal(res.redactedText.includes('[MRN_2]'), false);
  });

  it('fails closed if the post-redaction self-check detects residual regulated data', () => {
    const res = deidentifyText('Patient: Jane Doe SSN 078-05-1120', {
      _postCheckOverride: () => ({
        findings: [{ category: 'SSN', framework: 'HIPAA' }],
      }),
    });
    assert.equal(res.selfCheckPassed, false);
    assert.equal(res.failedClosed, true);
    assert.equal(res.redactedText, '[CORDON_FAIL_CLOSED_REDACTION_REQUIRED]');
  });

  it('redacts Jira ADF documents including styled split text nodes', () => {
    const adf = {
      type: 'doc',
      version: 1,
      content: [
        {
          type: 'paragraph',
          content: [
            { type: 'text', text: 'Patient: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: 'Jane Doe (DOB 04/12/1982), MRN-884120' },
          ],
        },
        {
          type: 'paragraph',
          content: [{ type: 'text', text: 'Card 4532-0151-1283-0366 failed.' }],
        },
      ],
    };
    const res = redactAdfDocument(adf);
    assert.equal(res.changed, true);
    assert.equal(res.selfCheckPassed, true);
    assert.equal(res.failedClosed, false);
    const finalText = extractAdfText(res.adf);
    assert.equal(finalText.includes('Jane Doe'), false);
    assert.equal(finalText.includes('MRN-884120'), false);
    assert.equal(finalText.includes('4532-0151-1283-0366'), false);
    assert.equal(scanText(finalText).clean, true);
  });
});

describe('3. Vault SQL/KVS/Memory Fallback, SHA-256 Ledger & Offline Verifier', () => {
  it('reports persisted=false on memory fallback and persisted=true on SQL/KVS backends', async () => {
    const memVault = createVault({ sqlClient: null, kvsClient: null });
    const rMem = await memVault.appendAuditEntry({
      issueKey: 'CLIN-1',
      action: 'SCAN_CLEAN',
      actorAccountId: 'acct-1',
      actorDisplay: 'Alice',
      actorType: 'HUMAN',
      summary: 'Verified clean ticket.',
    });
    assert.equal(rMem.persisted, false);
    assert.equal(rMem.backend, 'memory');

    const kvsStore = new Map();
    const kvsMock = {
      get: async (k) => kvsStore.get(k),
      set: async (k, v) => kvsStore.set(k, structuredClone(v)),
      getSecret: async (k) => kvsStore.get(`sec:${k}`),
      setSecret: async (k, v) => kvsStore.set(`sec:${k}`, v),
    };
    const kvsVault = createVault({ sqlClient: null, kvsClient: kvsMock });
    const rKvs = await kvsVault.appendAuditEntry({
      issueKey: 'CLIN-2',
      action: 'VIOLATION_DETECTED',
      actorAccountId: 'cordon-trigger',
      actorDisplay: 'Cordon Trigger',
      actorType: 'AUTOMATION',
      summary: 'Detected 1 HIPAA finding.',
    });
    assert.equal(rKvs.persisted, true);
    assert.equal(rKvs.backend, 'forge-kvs');
  });

  it('verifies SHA-256 ledger chain integrity and detects tampering offline', async () => {
    const vault = createVault({ sqlClient: null, kvsClient: null });
    await vault.appendAuditEntry({
      issueKey: 'CLIN-142',
      action: 'VIOLATION_DETECTED',
      actorAccountId: 'cordon-trigger',
      actorDisplay: 'Cordon Trigger',
      actorType: 'AUTOMATION',
      summary: 'Detected 2 HIPAA findings.',
    });
    await vault.appendAuditEntry({
      issueKey: 'CLIN-142',
      action: 'MCP_DEIDENTIFIED',
      actorAccountId: 'rovo-mcp',
      actorDisplay: 'Rovo MCP',
      actorType: 'ROVO_MCP',
      summary: 'Served Safe Harbor context.',
    });
    await vault.appendAuditEntry({
      issueKey: 'CLIN-142',
      action: 'REDACTED',
      actorAccountId: 'acct-officer',
      actorDisplay: 'Dr. Elena Vance',
      actorType: 'HUMAN',
      summary: 'Redacted 2 findings.',
    });

    const packet = await exportAuditPacket({}, {}, { vault });
    assert.equal(packet.ledgerIntegrity.valid, true);
    assert.equal(packet.ledgerIntegrity.genesisHash, GENESIS_HASH);
    assert.equal(packet.ledger.length, 3);

    const offlineValid = verifyAuditPacket(packet);
    assert.equal(offlineValid.valid, true);
    assert.equal(offlineValid.chainValid, true);
    assert.equal(offlineValid.zeroRawPhi, true);
    assert.deepEqual(offlineValid.actorBreakdown, { HUMAN: 1, AUTOMATION: 1, ROVO_MCP: 1 });

    // Tamper with one summary field -> verifier MUST fail!
    const tampered = structuredClone(packet);
    tampered.ledger[1].summary = 'Tampered audit summary';
    const offlineTampered = verifyAuditPacket(tampered);
    assert.equal(offlineTampered.valid, false);
    assert.equal(offlineTampered.chainValid, false);
    assert.equal(verifyLedgerChain(tampered.ledger).valid, false);
  });
});

describe('4. DEDICATED ZERO-RAW-PHI PERSISTENCE TEST', () => {
  it('guarantees ZERO raw PHI, PCI, IBAN, or secret strings ever enter SQL params, KVS, ledger, exports, or breach triage tickets', async () => {
    const sqlQueries = [];
    const sqlRows = {
      cordon_policies: [],
      cordon_issues: [],
      cordon_findings: [],
      cordon_waivers: [],
      cordon_audit_ledger: [],
    };

    const sqlSpy = {
      executeDDL: async (ddl) => {
        sqlQueries.push({ type: 'DDL', ddl, params: [] });
        return { rows: [] };
      },
      prepare: (query) => {
        let bound = [];
        const stmt = {
          bindParams: (...args) => {
            bound = args;
            return stmt;
          },
          execute: async () => {
            sqlQueries.push({ type: 'SQL', query, params: structuredClone(bound) });
            if (query.startsWith('SELECT seq, entry_hash FROM cordon_audit_ledger')) {
              const last = sqlRows.cordon_audit_ledger.at(-1);
              return { rows: last ? [{ seq: last.seq, entry_hash: last.entry_hash }] : [] };
            }
            if (query.startsWith('INSERT INTO cordon_audit_ledger')) {
              sqlRows.cordon_audit_ledger.push({
                seq: bound[0],
                id: bound[1],
                timestamp: bound[2],
                issue_key: bound[3],
                action: bound[4],
                actor_account_id: bound[5],
                actor_display: bound[6],
                actor_type: bound[7],
                summary: bound[8],
                prev_hash: bound[9],
                entry_hash: bound[10],
              });
              return { rows: [] };
            }
            if (query.startsWith('SELECT * FROM cordon_audit_ledger')) {
              const filtered =
                bound.length > 0
                  ? sqlRows.cordon_audit_ledger.filter((r) => r.issue_key === bound[0])
                  : sqlRows.cordon_audit_ledger;
              return { rows: filtered };
            }
            if (query.startsWith('SELECT')) {
              return { rows: [] };
            }
            return { rows: [] };
          },
        };
        return stmt;
      },
    };

    const kvsWrites = [];
    const kvsMap = new Map();
    const kvsSpy = {
      get: async (k) => kvsMap.get(k),
      set: async (k, v) => {
        kvsWrites.push({ key: k, value: structuredClone(v) });
        kvsMap.set(k, structuredClone(v));
      },
      getSecret: async (k) => kvsMap.get(`secret:${k}`),
      setSecret: async (k, v) => kvsMap.set(`secret:${k}`, v),
    };

    // Exercise SQL DDL spy first
    const sqlVault = createVault({ sqlClient: sqlSpy, kvsClient: kvsSpy });
    await sqlVault.appendAuditEntry({
      issueKey: 'CLIN-999',
      action: 'VIOLATION_DETECTED',
      actorAccountId: 'cordon-trigger',
      actorDisplay: 'Cordon Trigger',
      actorType: 'AUTOMATION',
      summary: 'Accidental raw echo test: Patient: Jane Doe SSN 078-05-1120 card 4532-0151-1283-0366',
    });
    assert.equal(sqlQueries.filter((q) => q.type === 'DDL').length, SQL_DDL_STATEMENTS.length);

    // Full lifecycle on KVS-backed vault with raw PHI/PCI/secret payloads
    const vault = createVault({ sqlClient: null, kvsClient: kvsSpy });

    const rawSecrets = [
      '078-05-1120',
      'MRN-884120',
      'Jane Doe',
      '04/12/1982',
      '4532-0151-1283-0366',
      'AKIAIOSFODNN7EXAMPLE',
      'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
      'DE89 3704 0044 0532 0130 00',
      'Sup3rS3cr3tPass',
    ];

    const sensitiveIssue = {
      id: '10142',
      key: 'CLIN-142',
      fields: {
        project: { key: 'CLIN' },
        summary: 'Urgent sync error for Patient: Jane Doe MRN-884120 SSN 078-05-1120',
        description: makeAdf(
          'Patient: Jane Doe (DOB 04/12/1982), MRN-884120, SSN 078-05-1120, IBAN DE89 3704 0044 0532 0130 00.'
        ),
        comment: {
          comments: [
            {
              id: '501',
              author: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
              body: makeAdf(
                'Card 4532-0151-1283-0366, AWS AKIAIOSFODNN7EXAMPLE, GH ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789, DB postgresql://admin:Sup3rS3cr3tPass@prod.db.io:5432/ehr'
              ),
            },
          ],
        },
        reporter: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
        attachment: [],
      },
    };

    const apiClient = createMockForgeApi({
      issues: { 'CLIN-142': sensitiveIssue },
      currentUser: { accountId: 'acct-privacy-2', displayName: 'Dr. Elena Vance' },
    });

    await onIssueUpdated({ issue: sensitiveIssue }, {}, { vault, apiClient });
    await openBreachTriageTask({ issueKey: 'CLIN-142' }, { accountId: 'acct-privacy-2' }, { vault, apiClient });
    await getSafeContextAction({ issueKey: 'CLIN-142' }, { accountId: 'acct-privacy-2' }, { vault, apiClient });
    await saveWaiver(
      {
        issueKey: 'CLIN-142',
        // Even if a human accidentally types an SSN in the waiver justification, vault scrubs it!
        reason: 'Verified synthetic QA ticket referencing 078-05-1120 and MRN-884120.',
      },
      { accountId: 'acct-privacy-2' },
      { vault, apiClient }
    );
    await redactIssueNow({ issueKey: 'CLIN-142' }, { accountId: 'acct-privacy-2' }, { vault, apiClient });
    const packet = await exportAuditPacket({}, {}, { vault });

    // Gather ALL persisted surfaces + breach triage ticket POST body
    const triagePostCalls = apiClient.calls.filter(
      (c) => c.surface === 'JIRA' && c.method === 'POST' && c.url.endsWith('/rest/api/3/issue')
    );
    assert.equal(triagePostCalls.length, 1);

    const inspectedPayloads = [
      { name: 'SQL bind params', data: JSON.stringify(sqlQueries) },
      { name: 'KVS persisted writes', data: JSON.stringify(kvsWrites) },
      { name: 'Exported audit packet', data: JSON.stringify(packet) },
      { name: 'Breach triage Jira ticket', data: JSON.stringify(triagePostCalls) },
    ];

    for (const surface of inspectedPayloads) {
      for (const secret of rawSecrets) {
        assert.equal(
          surface.data.includes(secret),
          false,
          `RAW SENSITIVE VALUE "${secret}" LEAKED INTO ${surface.name}!`
        );
      }
    }

    assert.equal(verifyAuditPacket(packet).valid, true);
  });
});

describe('5. Teamwork Graph Blast-Radius (Live & Degraded Fallback)', () => {
  it('matches linked Jira and Confluence spread via HMAC digests in LIVE TWG mode without querying raw PHI', async () => {
    const tenantSecret = 'twg-test-secret-key';
    const sourceScan = scanText('Patient MRN-884120 and card 4532-0151-1283-0366.', { tenantSecret });

    const apiClient = createMockForgeApi({
      issues: {
        'ENG-319': {
          id: '20319',
          key: 'ENG-319',
          fields: {
            summary: 'HL7 retry worker bug',
            description: makeAdf('Repro copied MRN-884120 from clinical support.'),
            comment: { comments: [] },
          },
        },
      },
      confluencePages: {
        8821: {
          id: '8821',
          title: 'Ward 4B Triage Note',
          body: {
            storage: {
              value: '<p>Follow-up on CLIN-142 card 4532 0151 1283 0366 (reformatted spaces)</p>',
            },
          },
        },
      },
      twgResponse: {
        data: {
          relatedObjects: {
            edges: [
              {
                relationshipType: 'Blocks',
                node: { id: 'ari:cloud:jira:c:issue/20319', type: 'JIRA_ISSUE', key: 'ENG-319', title: 'HL7 retry worker bug' },
              },
              {
                relationshipType: 'Mentioned in Confluence',
                node: {
                  id: 'ari:cloud:confluence:c:page/8821',
                  type: 'CONFLUENCE_PAGE',
                  pageId: '8821',
                  title: 'Ward 4B Triage Note',
                  url: '/wiki/spaces/CLIN/pages/8821',
                },
              },
            ],
          },
        },
      },
    });

    const report = await scanBlastRadius({
      issueKey: 'CLIN-142',
      issueId: '10142',
      cloudId: 'cloud-123',
      sourceFindings: sourceScan.findings,
      tenantSecret,
      apiClient,
    });

    assert.equal(report.status, 'live');
    assert.equal(report.source, 'TWG_LIVE');
    assert.equal(report.linkedHits.length, 2);
    assert.equal(report.linkedHits.some((h) => h.surface === 'JIRA' && h.keyOrId === 'ENG-319'), true);
    assert.equal(report.linkedHits.some((h) => h.surface === 'CONFLUENCE' && h.keyOrId === 'CONF-8821'), true);

    // Ensure raw PHI was NEVER sent inside any TWG GraphQL payload
    const twgCall = apiClient.calls.find((c) => c.surface === 'TWG');
    assert.equal(JSON.stringify(twgCall).includes('MRN-884120'), false);
    assert.equal(JSON.stringify(twgCall).includes('4532-0151-1283-0366'), false);
  });

  it('gracefully falls back to DEGRADED REST link traversal when Teamwork Graph is unavailable', async () => {
    const tenantSecret = 'twg-degraded-secret';
    const sourceScan = scanText('Escalation MRN-884120', { tenantSecret });

    const apiClient = createMockForgeApi({
      twgShouldFail: true,
      issues: {
        'CLIN-142': {
          id: '10142',
          key: 'CLIN-142',
          fields: {
            summary: 'Intake issue',
            issuelinks: [
              {
                type: { outward: 'blocks' },
                outwardIssue: { key: 'ENG-319', fields: { summary: 'HL7 worker' } },
              },
            ],
          },
          remotelinks: [],
        },
        'ENG-319': {
          id: '20319',
          key: 'ENG-319',
          fields: {
            summary: 'HL7 worker',
            description: makeAdf('Investigating MRN-884120 timeout.'),
            comment: { comments: [] },
          },
        },
      },
      confluencePages: {
        8821: {
          id: '8821',
          title: 'Postmortem CLIN-142',
          body: { storage: { value: '<p>CLIN-142 referenced MRN-884120</p>' } },
        },
      },
    });

    const report = await scanBlastRadius({
      issueKey: 'CLIN-142',
      sourceFindings: sourceScan.findings,
      tenantSecret,
      apiClient,
    });

    assert.equal(report.status, 'degraded');
    assert.equal(report.source, 'DEGRADED');
    assert.equal(report.linkedHits.length, 2);
  });
});

describe('6. Live Workflow Validator & Strict Separation of Duties (SoD)', () => {
  it('runs LIVE scanText at workflow transition time, enforces SoD waivers, and re-blocks on new leaks', async () => {
    const vault = createVault({ sqlClient: null, kvsClient: null });
    const issueObj = {
      id: '10142',
      key: 'CLIN-142',
      fields: {
        project: { key: 'CLIN' },
        summary: 'Intake timeout',
        description: makeAdf('Patient: Jane Doe SSN 078-05-1120'),
        comment: { comments: [] },
        reporter: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
        attachment: [],
      },
    };

    const authorApi = createMockForgeApi({
      issues: { 'CLIN-142': issueObj },
      currentUser: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
    });

    // 1. Live validator blocks immediately even BEFORE any trigger ran or cached state existed
    const gateBlocked = await validateComplianceGate(
      { issue: { key: 'CLIN-142' } },
      {},
      { vault, apiClient: authorApi }
    );
    assert.equal(gateBlocked.result, false);
    assert.match(gateBlocked.errorMessage, /BLOCKED/);

    // Scan issue into vault
    await getIssueCompliance({ issueKey: 'CLIN-142' }, { accountId: 'acct-author-1' }, { vault, apiClient: authorApi });

    // 2. STRICT SoD: Author attempting to waive their own finding MUST BE REJECTED + logged
    await assert.rejects(
      () =>
        saveWaiver(
          { issueKey: 'CLIN-142', reason: 'Trying to self-approve my own ticket leak.' },
          { accountId: 'acct-author-1' },
          { vault, apiClient: authorApi }
        ),
      /Separation of Duties/
    );

    const afterDenied = await vault.listAuditEntries({ issueKey: 'CLIN-142' });
    assert.equal(afterDenied.entries.some((e) => e.action === 'WAIVER_DENIED' && e.actorType === 'HUMAN'), true);

    // 3. Different Privacy Officer CAN approve waiver -> workflow gate now ALLOWS transition
    const officerApi = createMockForgeApi({
      issues: authorApi.stateIssues,
      currentUser: { accountId: 'acct-privacy-2', displayName: 'Dr. Elena Vance' },
    });

    const waivedState = await saveWaiver(
      { issueKey: 'CLIN-142', reason: 'Approved synthetic test fixture under QA protocol.' },
      { accountId: 'acct-privacy-2' },
      { vault, apiClient: officerApi }
    );
    assert.equal(waivedState.gate.status, 'WAIVED');

    const gateWaived = await validateComplianceGate(
      { issue: { key: 'CLIN-142' } },
      {},
      { vault, apiClient: officerApi }
    );
    assert.equal(gateWaived.result, true);

    // 4. If a NEW leak is pasted AFTER waiver, live validator MUST BLOCK AGAIN!
    officerApi.stateIssues['CLIN-142'].fields.description = makeAdf(
      'Patient: Jane Doe SSN 078-05-1120 plus new card 4532-0151-1283-0366'
    );
    const gateReblocked = await validateComplianceGate(
      { issue: { key: 'CLIN-142' } },
      {},
      { vault, apiClient: officerApi }
    );
    assert.equal(gateReblocked.result, false);

    // 5. After 1-click Redact now, live validator ALLOWS transition
    const redactedState = await redactIssueNow(
      { issueKey: 'CLIN-142' },
      { accountId: 'acct-privacy-2' },
      { vault, apiClient: officerApi }
    );
    assert.equal(redactedState.gate.status, 'CLEAN');
    assert.equal(redactedState.redactionNotice?.showHistoryPurgeNotice, true);

    const gateClean = await validateComplianceGate(
      { issue: { key: 'CLIN-142' } },
      {},
      { vault, apiClient: officerApi }
    );
    assert.equal(gateClean.result, true);

    // 6. Fail-closed when Jira fetch fails under strict gate
    const failingApi = createMockForgeApi({ failJiraFetch: true });
    const gateFailClosed = await validateComplianceGate(
      { issue: { key: 'CLIN-142' } },
      {},
      { vault, apiClient: failingApi }
    );
    assert.equal(gateFailClosed.result, false);
    assert.match(gateFailClosed.errorMessage, /failed closed/i);
  });
});

describe('7. All 5 Rovo / cordon-mcp Tool Contracts & Dynamic Context Badge', () => {
  it('executes all 5 MCP actions with actorType=ROVO_MCP and zero raw PHI', async () => {
    const vault = createVault({ sqlClient: null, kvsClient: null });
    const apiClient = createMockForgeApi({
      issues: {
        'CLIN-142': {
          id: '10142',
          key: 'CLIN-142',
          fields: {
            project: { key: 'CLIN' },
            summary: 'Patient intake timeout',
            description: makeAdf('Patient: Jane Doe (DOB 04/12/1982), MRN-884120, SSN 078-05-1120.'),
            comment: {
              comments: [
                {
                  id: '99',
                  author: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
                  body: makeAdf('Fallback card 4532-0151-1283-0366.'),
                },
              ],
            },
            reporter: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
            attachment: [
              { id: 'att-1', filename: 'ehr-screen.png', mimeType: 'image/png', size: 204800 },
            ],
          },
        },
      },
      currentUser: { accountId: 'acct-engineer-3', displayName: 'Marcus Chen' },
    });

    // Tool 1: scan-issue-compliance
    const scanRes = await scanIssueComplianceAction(
      { issueKey: 'CLIN-142' },
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(scanRes.actorType, 'ROVO_MCP');
    assert.equal(scanRes.payload.zeroRawPhiReturned, true);
    assert.equal(scanRes.payload.gate.status, 'BLOCKED');
    assert.equal(scanRes.payload.unverifiedAttachmentsCount, 1);
    assert.equal(JSON.stringify(scanRes).includes('078-05-1120'), false);

    // Issue Context dynamic badge reflects blocked state
    const ctxProps = await getIssueContextProperties(
      { extension: { issue: { key: 'CLIN-142' } } },
      {},
      { vault }
    );
    assert.match(ctxProps.label, /^BLOCKED - /);

    // Tool 2a: get-safe-context in deidentify mode
    const safeCtx = await getSafeContextAction(
      { issueKey: 'CLIN-142' },
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(safeCtx.actorType, 'ROVO_MCP');
    assert.equal(safeCtx.status, 'DEIDENTIFIED');
    assert.equal(safeCtx.payload.safeContext.description.includes('[PATIENT_1]'), true);
    assert.equal(safeCtx.payload.safeContext.description.includes('[MRN_1]'), true);
    assert.equal(safeCtx.payload.safeContext.description.includes('[YEAR_1982]'), true);
    assert.equal(safeCtx.payload.safeContext.description.includes('[SSN_REDACTED]'), true);
    assert.equal(safeCtx.payload.safeContext.latestComment.includes('[PAN_REDACTED]'), true);
    assert.equal(JSON.stringify(safeCtx).includes('Jane Doe'), false);
    assert.equal(JSON.stringify(safeCtx).includes('4532-0151-1283-0366'), false);

    // Tool 2b: get-safe-context in strict block mode
    await saveProjectPolicy(
      { enabledFrameworks: ALL_FRAMEWORKS, mcpMode: 'block', strictWorkflowGate: true },
      { accountId: 'acct-admin' },
      { vault, apiClient }
    );
    const blockedCtx = await getSafeContextAction(
      { issueKey: 'CLIN-142' },
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(blockedCtx.actorType, 'ROVO_MCP');
    assert.equal(blockedCtx.status, 'BLOCKED');
    assert.equal(blockedCtx.payload.errorCode, 'BLOCKED_UNREDACTED_PHI');
    assert.equal(blockedCtx.payload.safeContext, undefined);

    // Tool 3: trace-leak-blast-radius
    const spreadRes = await traceLeakBlastRadiusAction(
      { issueKey: 'CLIN-142' },
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(spreadRes.actorType, 'ROVO_MCP');
    assert.equal(spreadRes.payload.zeroRawPhiReturned, true);

    // Tool 4: list-noncompliant-issues
    const listRes = await listNoncompliantIssuesAction(
      { projectKey: 'CLIN' },
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(listRes.actorType, 'ROVO_MCP');
    assert.equal(listRes.payload.nonCompliantCount, 1);
    assert.equal(listRes.payload.issues[0].issueKey, 'CLIN-142');

    // Tool 5: verify-retention-ledger
    const ledgerRes = await verifyRetentionLedgerAction(
      {},
      { accountId: 'acct-engineer-3' },
      { vault, apiClient }
    );
    assert.equal(ledgerRes.actorType, 'ROVO_MCP');
    assert.equal(ledgerRes.payload.ledgerIntegrityValid, true);
    assert.equal(ledgerRes.payload.rawPhiRowsDetected, 0);
    assert.equal(ledgerRes.payload.actorBreakdown.ROVO_MCP >= 6, true);

    // Verify seedClinicalDemo + getComplianceQueue + traceLeakSpread resolver wiring
    const demoState = await seedClinicalDemo({ issueKey: 'CLIN-200' }, { accountId: 'acct-judge' }, { vault, apiClient });
    assert.equal(demoState.gate.status, 'BLOCKED');
    const queue = await getComplianceQueue({}, {}, { vault });
    assert.equal(queue.issues.some((i) => i.issueKey === 'PLAT-91' && i.gateStatus === 'CLEAN'), true);
    const traced = await traceLeakSpread({ issueKey: 'CLIN-200' }, { accountId: 'acct-judge' }, { vault, apiClient });
    assert.equal(traced.issueKey, 'CLIN-200');
  });
});

describe('8. 50-Case Zero-Label-Leakage Benchmark Gate', () => {
  it('achieves >=96% precision, >=96% recall, <=4% FPR, and 0 raw PHI persisted', async () => {
    const report = await runBenchmark();
    assert.equal(report.totalCases, 50);
    assert.ok(report.metrics.precisionPct >= 96, `Precision ${report.metrics.precisionPct}% < 96%`);
    assert.ok(report.metrics.recallPct >= 96, `Recall ${report.metrics.recallPct}% < 96%`);
    assert.ok(
      report.metrics.falsePositiveRatePct <= 4,
      `FPR ${report.metrics.falsePositiveRatePct}% > 4%`
    );
    assert.equal(report.metrics.rawPhiPersistedCount, 0);
    assert.equal(report.metrics.deidentificationSelfCheckPassRatePct, 100);
  });
});

describe('9. Breach Clocks, Custom Org Patterns, Live Sandbox & Safe Context Preview', () => {
  it('computes PCI-DSS 24h, GDPR Art. 33 72h, and HIPAA 60d breach clocks with spread escalation', () => {
    const detectedAt = '2026-12-21T12:00:00.000Z';
    const now = '2026-12-21T16:00:00.000Z'; // 4 hours later
    const findings = [
      { id: 'f1', framework: 'HIPAA', category: 'MRN', status: 'OPEN', detectedAt },
      { id: 'f2', framework: 'PCI', category: 'PAN', status: 'OPEN', detectedAt },
    ];
    const clocks = computeBreachClocks(findings, { spreadMatchCount: 2, now });
    assert.equal(clocks.length, 3);

    const pci = clocks.find((c) => c.id === 'pci-12-10');
    const gdpr = clocks.find((c) => c.id === 'gdpr-art-33');
    const hipaa = clocks.find((c) => c.id === 'hipaa-164-404');
    assert.ok(pci && gdpr && hipaa);
    assert.equal(pci.remainingLabel, '20h 0m left');
    assert.equal(gdpr.remainingLabel, '2d 20h left');
    assert.equal(hipaa.escalated, true);
    assert.equal(hipaa.severity, 'CRITICAL');
    assert.ok(hipaa.escalationReason.includes('2 linked surface'));

    // Redacted findings produce zero active breach clocks
    const cleanClocks = computeBreachClocks(
      findings.map((f) => ({ ...f, status: 'REDACTED' })),
      { spreadMatchCount: 2, now }
    );
    assert.equal(cleanClocks.length, 0);
  });

  it('validates custom org patterns, persists via saveCustomOrgPatterns, and runs zero-persistence sandbox', async () => {
    const invalid = validateCustomPattern({ name: 'Bad', regex: '(unclosed', framework: 'HIPAA' });
    assert.equal(invalid.valid, false);
    const emptyMatch = validateCustomPattern({ name: 'Empty', regex: '.*', framework: 'HIPAA' });
    assert.equal(emptyMatch.valid, false);

    const vault = createVault({ sqlClient: null, kvsClient: null });
    const apiClient = createMockForgeApi({
      currentUser: { accountId: 'acct-admin-1', displayName: 'Dr. Elena Vance' },
    });

    const queue = await saveCustomOrgPatterns(
      {
        patterns: [
          {
            id: 'cust-trial',
            name: 'Clinical Trial ID',
            framework: 'HIPAA',
            regex: 'TRIAL-\\d{6}',
            token: '[TRIAL_ID_REDACTED]',
            enabled: true,
          },
        ],
      },
      { accountId: 'acct-admin-1' },
      { vault, apiClient }
    );
    assert.equal(queue.customPatterns.length, 1);
    assert.equal(queue.customPatterns[0].token, '[TRIAL_ID_REDACTED]');

    const ledgerCountBefore = (await vault.listAuditEntries()).entries.length;
    const sandbox = await testPolicySandbox(
      {
        text: 'Patient enrolled in TRIAL-482910 with SSN 078-05-1120.',
      },
      {},
      { vault }
    );
    const ledgerCountAfter = (await vault.listAuditEntries()).entries.length;

    assert.equal(sandbox.persisted, false);
    assert.equal(ledgerCountAfter, ledgerCountBefore);
    assert.equal(sandbox.findings.length, 2);
    assert.equal(sandbox.selfCheckPassed, true);
    assert.ok(sandbox.deidentifiedText.includes('[TRIAL_ID_REDACTED]'));
    assert.ok(sandbox.deidentifiedText.includes('[SSN_REDACTED]'));
    assert.ok(!sandbox.deidentifiedText.includes('TRIAL-482910'));
    assert.ok(!sandbox.deidentifiedText.includes('078-05-1120'));
  });

  it('includes Safe Context preview with substitutions and both de-identify and block MCP envelopes', async () => {
    const vault = createVault({ sqlClient: null, kvsClient: null });
    const apiClient = createMockForgeApi({
      currentUser: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
      issues: {
        'CLIN-501': {
          id: '50100',
          key: 'CLIN-501',
          fields: {
            project: { key: 'CLIN' },
            summary: 'Intake sync issue',
            description: makeAdf('Patient: Jane Doe (MRN-884120, SSN 078-05-1120) failed HL7 sync.'),
            comment: { comments: [] },
            reporter: { accountId: 'acct-author-1', displayName: 'Jordan Patel' },
            attachment: [],
            issuelinks: [],
          },
        },
      },
    });

    const state = await getIssueCompliance(
      { issueKey: 'CLIN-501' },
      { accountId: 'acct-author-1' },
      { vault, apiClient }
    );
    assert.ok(state.safeContextPreview);
    assert.equal(state.safeContextPreview.substitutions.length, 3);
    assert.equal(state.safeContextPreview.deidentifyEnvelope.status, 'DEIDENTIFIED');
    assert.equal(state.safeContextPreview.blockEnvelope.status, 'BLOCKED');
    assert.equal(
      state.safeContextPreview.blockEnvelope.payload.errorCode,
      'BLOCKED_UNREDACTED_PHI'
    );
    const serialized = JSON.stringify(state.safeContextPreview);
    assert.ok(!serialized.includes('Jane Doe'));
    assert.ok(!serialized.includes('MRN-884120'));
    assert.ok(!serialized.includes('078-05-1120'));
    assert.ok(state.breachClocks.some((c) => c.id === 'hipaa-164-404'));
    assert.ok(state.breachClocks.some((c) => c.id === 'gdpr-art-33'));
  });
});
