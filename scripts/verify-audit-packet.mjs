#!/usr/bin/env node
/**
 * Cordon Standalone Offline Audit Packet Verifier (Zero Dependencies)
 *
 * Usage:
 *   node scripts/verify-audit-packet.mjs cordon-audit-packet.json
 *   node scripts/verify-audit-packet.mjs cordon-audit-packet.json --json
 *
 * Verifies:
 *   1. Full SHA-256 hash-chain continuity from GENESIS_HASH across every ledger row.
 *   2. Metadata consistency with ledgerIntegrity (entryCount, genesisHash, tipHash).
 *   3. Zero raw PHI, PCI PANs, IBANs, or API secrets present in the exported packet.
 *   4. Human vs Automation vs Rovo MCP actor attribution totals.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

const IBAN_LENGTHS = Object.freeze({
  AT: 20, BE: 16, CH: 21, DE: 22, DK: 18, ES: 24, FI: 18, FR: 27,
  GB: 22, IE: 22, IT: 27, LU: 20, NL: 18, NO: 15, PL: 28, PT: 25, SE: 24,
});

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

function isValidSsn(a, g, s) {
  const area = Number(a);
  const group = Number(g);
  const serial = Number(s);
  return area > 0 && area !== 666 && area < 900 && group > 0 && serial > 0;
}

function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits) || /^(\d)\1+$/.test(digits)) {
    return false;
  }
  const first = digits[0];
  if (!['3', '4', '5', '6'].includes(first)) {
    return false;
  }
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidIban(raw) {
  const compact = raw.replace(/[\s-]+/g, '').toUpperCase();
  const expected = IBAN_LENGTHS[compact.slice(0, 2)];
  if (!expected || compact.length !== expected) {
    return false;
  }
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      rem = (rem * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      rem = (rem * 100 + (code - 55)) % 97;
    } else {
      return false;
    }
  }
  return rem === 1;
}

function findRawSensitiveLeaks(text) {
  const hits = [];
  if (typeof text !== 'string' || text.length === 0) {
    return hits;
  }

  let m;
  const ssnRe = /(?<![A-Za-z0-9.-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9-])/g;
  while ((m = ssnRe.exec(text)) !== null) {
    if (isValidSsn(m[1], m[2], m[3])) {
      hits.push('SSN');
    }
  }

  const panRe = /(?<![A-Za-z0-9-])(\d(?:[\s-]?\d){12,18})(?![A-Za-z0-9-])/g;
  while ((m = panRe.exec(text)) !== null) {
    const digits = m[1].replace(/\D+/g, '');
    if (isLuhnValid(digits)) {
      hits.push('PAN');
    }
  }

  if (/\bMRN[-:\s#]*[A-Z]{0,2}\d{5,12}\b/i.test(text)) {
    hits.push('MRN');
  }
  if (/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(text)) {
    hits.push('AWS_ACCESS_KEY');
  }
  if (/\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b/.test(text)) {
    hits.push('GITHUB_TOKEN');
  }
  if (/\b(?:sk|pk|rk)_live_[0-9A-Za-z]{16,128}\b/.test(text)) {
    hits.push('STRIPE_KEY');
  }
  if (/-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----/.test(text)) {
    hits.push('PEM_PRIVATE_KEY');
  }
  if (/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/.test(text)) {
    hits.push('JWT_TOKEN');
  }
  if (/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/@]+:(?!\*{3,})[^@\s/]+@[^\s"'<>]+/i.test(text)) {
    hits.push('DB_CONN_STRING');
  }

  const ibanRe = /\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?)\b/g;
  while ((m = ibanRe.exec(text)) !== null) {
    if (isValidIban(m[1])) {
      hits.push('IBAN');
    }
  }

  return Array.from(new Set(hits));
}

export function verifyAuditPacket(packet) {
  const errors = [];
  const rawPhiFindings = [];

  if (!packet || typeof packet !== 'object') {
    return {
      valid: false,
      chainValid: false,
      zeroRawPhi: false,
      entryCount: 0,
      tipHash: GENESIS_HASH,
      actorBreakdown: { HUMAN: 0, AUTOMATION: 0, ROVO_MCP: 0 },
      errors: ['Audit packet must be a JSON object.'],
      rawPhiFindings: [],
    };
  }

  const ledger = Array.isArray(packet.ledger) ? packet.ledger : null;
  if (!ledger) {
    return {
      valid: false,
      chainValid: false,
      zeroRawPhi: false,
      entryCount: 0,
      tipHash: GENESIS_HASH,
      actorBreakdown: { HUMAN: 0, AUTOMATION: 0, ROVO_MCP: 0 },
      errors: ['Audit packet is missing a ledger array.'],
      rawPhiFindings: [],
    };
  }

  const ordered = ledger.slice().sort((a, b) => Number(a.seq) - Number(b.seq));
  let expectedPrev = GENESIS_HASH;
  let chainValid = true;
  const actorBreakdown = { HUMAN: 0, AUTOMATION: 0, ROVO_MCP: 0 };

  for (let i = 0; i < ordered.length; i += 1) {
    const row = ordered[i];
    const expectedSeq = i + 1;

    if (Number(row.seq) !== expectedSeq) {
      chainValid = false;
      errors.push(`Sequence mismatch at index ${i}: expected seq #${expectedSeq}, found #${row.seq}.`);
    }

    if (row.prevHash !== expectedPrev) {
      chainValid = false;
      errors.push(`Broken prevHash at seq #${row.seq}: expected ${expectedPrev}, got ${row.prevHash}.`);
    }

    const recomputed = computeEntryHash(row);
    if (recomputed !== row.entryHash) {
      chainValid = false;
      errors.push(`Tampered entryHash at seq #${row.seq}: expected ${recomputed}, got ${row.entryHash}.`);
    }

    expectedPrev = row.entryHash;

    if (row.actorType === 'HUMAN' || row.actorType === 'AUTOMATION' || row.actorType === 'ROVO_MCP') {
      actorBreakdown[row.actorType] += 1;
    }

    const rowLeaks = findRawSensitiveLeaks(`${row.summary || ''} ${row.actorDisplay || ''}`);
    if (rowLeaks.length > 0) {
      rawPhiFindings.push({
        location: `ledger[seq=${row.seq}]`,
        categories: rowLeaks,
      });
    }
  }

  const tipHash = ordered.length > 0 ? ordered[ordered.length - 1].entryHash : GENESIS_HASH;

  if (packet.ledgerIntegrity && typeof packet.ledgerIntegrity === 'object') {
    if (
      typeof packet.ledgerIntegrity.entryCount === 'number' &&
      packet.ledgerIntegrity.entryCount !== ordered.length
    ) {
      chainValid = false;
      errors.push(
        `ledgerIntegrity.entryCount (${packet.ledgerIntegrity.entryCount}) does not match ledger length (${ordered.length}).`
      );
    }
    if (packet.ledgerIntegrity.genesisHash && packet.ledgerIntegrity.genesisHash !== GENESIS_HASH) {
      chainValid = false;
      errors.push('ledgerIntegrity.genesisHash does not match canonical genesis hash.');
    }
    if (packet.ledgerIntegrity.tipHash && packet.ledgerIntegrity.tipHash !== tipHash) {
      chainValid = false;
      errors.push('ledgerIntegrity.tipHash does not match recomputed chain tip hash.');
    }
  }

  if (Array.isArray(packet.issues)) {
    for (const issue of packet.issues) {
      const leaks = findRawSensitiveLeaks(String(issue?.summary || ''));
      if (leaks.length > 0) {
        rawPhiFindings.push({
          location: `issues[${issue?.issueKey || 'unknown'}]`,
          categories: leaks,
        });
      }
    }
  }

  const zeroRawPhi = rawPhiFindings.length === 0;
  if (!zeroRawPhi) {
    errors.push(`Detected ${rawPhiFindings.length} raw PHI/PCI/secret leak(s) inside audit export.`);
  }

  return {
    valid: chainValid && zeroRawPhi && errors.length === 0,
    chainValid,
    zeroRawPhi,
    entryCount: ordered.length,
    genesisHash: GENESIS_HASH,
    tipHash,
    actorBreakdown,
    errors,
    rawPhiFindings,
  };
}

function runCli() {
  const args = process.argv.slice(2);
  const jsonOutput = args.includes('--json');
  const fileArg = args.find((a) => !a.startsWith('--'));

  if (!fileArg) {
    console.error('Usage: node scripts/verify-audit-packet.mjs <path-to-audit-packet.json> [--json]');
    process.exit(1);
  }

  const absPath = path.resolve(process.cwd(), fileArg);
  if (!fs.existsSync(absPath)) {
    console.error(`Audit packet file not found: ${absPath}`);
    process.exit(1);
  }

  let packet;
  try {
    packet = JSON.parse(fs.readFileSync(absPath, 'utf8'));
  } catch (err) {
    console.error(`Invalid JSON in ${absPath}: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }

  const result = verifyAuditPacket(packet);

  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('Cordon Offline Audit Packet Verification');
    console.log('----------------------------------------');
    console.log(`File:           ${absPath}`);
    console.log(`Hash Chain:     ${result.chainValid ? 'VERIFIED' : 'FAILED'}`);
    console.log(`Zero Raw PHI:   ${result.zeroRawPhi ? 'VERIFIED (0 raw leaks)' : 'FAILED'}`);
    console.log(`Ledger Rows:    ${result.entryCount}`);
    console.log(`Tip Hash:       ${result.tipHash}`);
    console.log(
      `Actors:         HUMAN=${result.actorBreakdown.HUMAN}, AUTOMATION=${result.actorBreakdown.AUTOMATION}, ROVO_MCP=${result.actorBreakdown.ROVO_MCP}`
    );
    if (result.errors.length > 0) {
      console.log('Errors:');
      for (const err of result.errors) {
        console.log(`  - ${err}`);
      }
    }
    console.log(`Overall Status: ${result.valid ? 'PASS' : 'FAIL'}`);
  }

  process.exit(result.valid ? 0 : 1);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli();
}
