import crypto from 'node:crypto';

export const ALL_FRAMEWORKS = Object.freeze(['HIPAA', 'PCI', 'ISO27001', 'GDPR']);

const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/;
const UNICODE_DASH_RE = /[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/;
const UNICODE_SPACE_RE = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/;

const SAFE_HARBOR_PLACEHOLDER_RE =
  /\[(?:PATIENT_\d+|MRN_\d+|YEAR_\d{4}|YEAR_REDACTED|SSN_REDACTED|MBI_REDACTED|DEA_REDACTED|ICD10_REDACTED|PHONE_REDACTED|EMAIL_REDACTED|ADDRESS_REDACTED|PAN_REDACTED|CVV_REDACTED|SECRET_[A-Z_]+_REDACTED|IBAN_REDACTED|CORDON_FAIL_CLOSED_[A-Z_]+|[A-Z][A-Z0-9_]{1,40}_REDACTED)\]/g;

const PATIENT_NAME_STOPWORDS = new Set([
  'unknown',
  'redacted',
  'anonymous',
  'pending',
  'none',
  'null',
  'not',
  'provided',
  'intake',
  'sync',
  'portal',
  'error',
  'service',
  'safety',
  'record',
  'chart',
  'status',
  'queue',
  'workflow',
  'module',
  'schema',
  'api',
  'handler',
  'endpoint',
  'ticket',
  'issue',
  'review',
  'update',
  'timeout',
]);

const SYSTEM_EMAIL_PREFIXES = new Set([
  'noreply',
  'no-reply',
  'donotreply',
  'do-not-reply',
  'mailer-daemon',
  'ci',
  'ci-bot',
  'build',
  'build-bot',
  'ops-bot',
  'dependabot',
  'github-actions',
  'jenkins',
  'bot',
  'alerts',
  'monitoring',
  'root',
  'postmaster',
]);

const SYSTEM_EMAIL_DOMAINS = new Set([
  'localhost',
  'internal.local',
  'cluster.local',
  'localdomain',
  'users.noreply.github.com',
]);

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
  BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22,
  DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
  GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
  IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27,
  MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
});

const CATEGORY_PRIORITY = Object.freeze({
  PEM_PRIVATE_KEY: 100,
  DB_CONN_STRING: 95,
  JWT_TOKEN: 92,
  STRIPE_KEY: 90,
  GITHUB_TOKEN: 90,
  AWS_ACCESS_KEY: 90,
  IBAN: 88,
  PAN: 85,
  SSN: 80,
  MBI: 78,
  MRN: 76,
  DEA: 74,
  STREET_ADDRESS: 70,
  EMAIL: 68,
  PATIENT_NAME: 66,
  CLINICAL_DATE: 64,
  ICD10: 60,
  PHONE: 55,
  CVV: 50,
  CUSTOM_PATTERN: 72,
});

const GDPR_PERSONAL_CATEGORIES = new Set([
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

export function validateCustomPattern(input) {
  if (!input || typeof input !== 'object') {
    return { valid: false, error: 'Pattern object is required.' };
  }
  const name = String(input.name || '').trim();
  const regex = String(input.regex || '').trim();
  const framework = ALL_FRAMEWORKS.includes(input.framework) ? input.framework : 'HIPAA';
  if (name.length < 2 || name.length > 64) {
    return { valid: false, error: 'Pattern name must be 2 to 64 characters.' };
  }
  if (regex.length < 2 || regex.length > 200) {
    return { valid: false, error: 'Regex must be 2 to 200 characters.' };
  }
  try {
    const compiled = new RegExp(regex, 'g');
    if (compiled.test('')) {
      return { valid: false, error: 'Regex must not match empty strings.' };
    }
  } catch (err) {
    return { valid: false, error: `Invalid regex: ${err instanceof Error ? err.message : 'syntax error'}` };
  }
  const rawToken = String(input.token || '').trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_');
  const cleanTokenBase = rawToken.replace(/^_+|_+$/g, '') || 'CUSTOM';
  const token = cleanTokenBase.endsWith('_REDACTED')
    ? `[${cleanTokenBase}]`
    : `[${cleanTokenBase}_REDACTED]`;

  return {
    valid: true,
    pattern: {
      id: String(input.id || `cust-${crypto.createHash('sha256').update(`${name}|${regex}`).digest('hex').slice(0, 8)}`),
      name,
      framework,
      regex,
      token,
      enabled: input.enabled !== false,
      createdAt: String(input.createdAt || new Date().toISOString()),
      createdBy: String(input.createdBy || 'Privacy Admin').slice(0, 120),
    },
  };
}

function formatDurationRemaining(remainingMs) {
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

/**
 * Computes live regulatory notification clocks whenever open findings exist:
 * - PCI-DSS Req 12.10: 24-hour cardholder incident triage window
 * - GDPR Art. 33: 72-hour supervisory authority notification window
 * - HIPAA 45 CFR 164.404: 60-day HHS/OCR breach notification window (escalated if Teamwork Graph spread > 0)
 */
export function computeBreachClocks(findings, options = {}) {
  const open = (Array.isArray(findings) ? findings : []).filter((f) => f && f.status === 'OPEN');
  if (open.length === 0) {
    return [];
  }

  const nowMs = Date.parse(options.now || new Date().toISOString());
  const effectiveNowMs = Number.isNaN(nowMs) ? Date.now() : nowMs;
  const spreadMatchCount = Number(options.spreadMatchCount) || 0;

  const earliestDetectedMs = (subset) => {
    let minMs = effectiveNowMs;
    for (const item of subset) {
      const parsed = Date.parse(item.detectedAt || '');
      if (!Number.isNaN(parsed) && parsed < minMs) {
        minMs = parsed;
      }
    }
    return minMs;
  };

  const clocks = [];

  // 1. PCI-DSS Req 12.10 (24h cardholder incident triage)
  const pciFindings = open.filter((f) => f.framework === 'PCI');
  if (pciFindings.length > 0) {
    const firstMs = earliestDetectedMs(pciFindings);
    const windowHours = 24;
    const deadlineMs = firstMs + windowHours * 3600 * 1000;
    const remainingMs = deadlineMs - effectiveNowMs;
    const overdue = remainingMs <= 0;
    clocks.push({
      id: 'pci-12-10',
      regulation: 'PCI-DSS Req 12.10',
      framework: 'PCI',
      windowLabel: '24h cardholder triage',
      windowHours,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || spreadMatchCount > 0,
      escalationReason:
        spreadMatchCount > 0
          ? `Cardholder data matched on ${spreadMatchCount} linked surface(s).`
          : overdue
            ? '24-hour PCI-DSS incident triage window exceeded.'
            : null,
      severity: overdue || remainingMs <= 6 * 3600 * 1000 ? 'CRITICAL' : 'WARNING',
    });
  }

  // 2. GDPR Art. 33 (72h supervisory authority notification)
  const gdprFindings = open.filter(
    (f) => f.framework === 'GDPR' || GDPR_PERSONAL_CATEGORIES.has(f.category)
  );
  if (gdprFindings.length > 0) {
    const firstMs = earliestDetectedMs(gdprFindings);
    const windowHours = 72;
    const deadlineMs = firstMs + windowHours * 3600 * 1000;
    const remainingMs = deadlineMs - effectiveNowMs;
    const overdue = remainingMs <= 0;
    clocks.push({
      id: 'gdpr-art-33',
      regulation: 'GDPR Art. 33',
      framework: 'GDPR',
      windowLabel: '72h DPA notice',
      windowHours,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || remainingMs <= 24 * 3600 * 1000,
      escalationReason: overdue
        ? '72-hour supervisory authority notification window exceeded.'
        : remainingMs <= 24 * 3600 * 1000
          ? 'Less than 24 hours left before GDPR Art. 33 deadline.'
          : null,
      severity: overdue || remainingMs <= 24 * 3600 * 1000 ? 'CRITICAL' : 'WARNING',
    });
  }

  // 3. HIPAA 45 CFR 164.404 (60-day HHS/OCR breach notification, escalated when Teamwork Graph spread > 0)
  const hipaaFindings = open.filter((f) => f.framework === 'HIPAA');
  if (hipaaFindings.length > 0) {
    const firstMs = earliestDetectedMs(hipaaFindings);
    const windowHours = 60 * 24;
    const deadlineMs = firstMs + windowHours * 3600 * 1000;
    const remainingMs = deadlineMs - effectiveNowMs;
    const overdue = remainingMs <= 0;
    const spreadEscalated = spreadMatchCount > 0;
    clocks.push({
      id: 'hipaa-164-404',
      regulation: 'HIPAA 45 CFR 164.404',
      framework: 'HIPAA',
      windowLabel: spreadEscalated ? '60d HHS/OCR (Escalated)' : '60d HHS/OCR notice',
      windowHours,
      firstDetectedAt: new Date(firstMs).toISOString(),
      deadlineAt: new Date(deadlineMs).toISOString(),
      remainingMs,
      remainingLabel: formatDurationRemaining(remainingMs),
      overdue,
      escalated: overdue || spreadEscalated,
      escalationReason: spreadEscalated
        ? `Escalated: Teamwork Graph matched PHI on ${spreadMatchCount} linked surface(s).`
        : overdue
          ? '60-day HIPAA breach notification window exceeded.'
          : null,
      severity: overdue || spreadEscalated ? 'CRITICAL' : 'ACTIVE',
    });
  }

  return clocks;
}

const MONTH_MAP = Object.freeze({
  jan: 1, january: 1,
  feb: 2, february: 2,
  mar: 3, march: 3,
  apr: 4, april: 4,
  may: 5,
  jun: 6, june: 6,
  jul: 7, july: 7,
  aug: 8, august: 8,
  sep: 9, sept: 9, september: 9,
  oct: 10, october: 10,
  nov: 11, november: 11,
  dec: 12, december: 12,
});

const DEFAULT_TENANT_SECRET = 'cordon-ephemeral-local-salt';

/**
 * Normalizes Unicode fullwidth characters, dash variants, spaces, and strips
 * zero-width characters while keeping exact original offset mappings so
 * obfuscated leaks are both detected and cleanly replaced in the source string.
 */
export function normalizeWithMap(rawText) {
  if (typeof rawText !== 'string' || rawText.length === 0) {
    return { normalized: '', origStart: [], origEnd: [] };
  }

  let normalized = '';
  const origStart = [];
  const origEnd = [];

  for (let i = 0; i < rawText.length; i += 1) {
    const ch = rawText[i];
    if (ZERO_WIDTH_RE.test(ch)) {
      continue;
    }

    let mapped = ch;
    const code = ch.charCodeAt(0);
    if (code >= 0xFF01 && code <= 0xFF5E) {
      mapped = String.fromCharCode(code - 0xFEE0);
    } else if (UNICODE_DASH_RE.test(ch)) {
      mapped = '-';
    } else if (UNICODE_SPACE_RE.test(ch)) {
      mapped = ' ';
    } else if (code > 127) {
      const nfkc = ch.normalize('NFKC');
      mapped = UNICODE_DASH_RE.test(nfkc) ? '-' : nfkc;
    }

    for (let j = 0; j < mapped.length; j += 1) {
      normalized += mapped[j];
      origStart.push(i);
      origEnd.push(i + 1);
    }
  }

  return { normalized, origStart, origEnd };
}

export function normalizeText(rawText) {
  return normalizeWithMap(rawText).normalized;
}

export function isValidSsnParts(areaStr, groupStr, serialStr) {
  const area = Number(areaStr);
  const group = Number(groupStr);
  const serial = Number(serialStr);
  if (!Number.isInteger(area) || !Number.isInteger(group) || !Number.isInteger(serial)) {
    return false;
  }
  if (area <= 0 || area === 666 || area >= 900) {
    return false;
  }
  if (group <= 0 || group > 99) {
    return false;
  }
  if (serial <= 0 || serial > 9999) {
    return false;
  }
  return true;
}

export function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isValidCardBin(digits) {
  const len = digits.length;
  if (len < 13 || len > 19) {
    return false;
  }
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }
  const p1 = digits[0];
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));

  // Visa
  if (p1 === '4' && (len === 13 || len === 16 || len === 19)) {
    return true;
  }
  // Mastercard (51-55 or 2221-2720)
  if (((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) && len === 16) {
    return true;
  }
  // American Express
  if ((p2 === 34 || p2 === 37) && len === 15) {
    return true;
  }
  // Discover
  if ((p4 === 6011 || (p3 >= 644 && p3 <= 649) || p2 === 65) && len >= 16 && len <= 19) {
    return true;
  }
  // Diners Club
  if (((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39) && len >= 14 && len <= 16) {
    return true;
  }
  // JCB
  if (p4 >= 3528 && p4 <= 3589 && len >= 16 && len <= 19) {
    return true;
  }
  // UnionPay / Maestro
  if ((p2 === 62 || p2 === 50 || (p2 >= 56 && p2 <= 69)) && len >= 13 && len <= 19) {
    return true;
  }
  return false;
}

export function isValidDeaNumber(candidate) {
  const upper = candidate.toUpperCase();
  if (!/^[ABCDEFGHJKLMPRSTUX][A-Z9]\d{7}$/.test(upper)) {
    return false;
  }
  const d = upper.slice(2).split('').map((c) => Number(c));
  const sum1 = d[0] + d[2] + d[4];
  const sum2 = (d[1] + d[3] + d[5]) * 2;
  const check = (sum1 + sum2) % 10;
  return check === d[6];
}

export function isValidIban(rawCandidate) {
  const compact = rawCandidate.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
    return false;
  }
  const country = compact.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[country];
  if (!expectedLen || compact.length !== expectedLen) {
    return false;
  }
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

function parseClinicalDate(dateStr) {
  let year = 0;
  let month = 0;
  let day = 0;

  let m = /^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/.exec(dateStr);
  if (m) {
    month = Number(m[1]);
    day = Number(m[2]);
    year = Number(m[3]);
  } else {
    m = /^(\d{4})[/-](\d{1,2})[/-](\d{1,2})$/.exec(dateStr);
    if (m) {
      year = Number(m[1]);
      month = Number(m[2]);
      day = Number(m[3]);
    } else {
      m = /^([A-Za-z]+)\s+(\d{1,2}),?\s+(\d{4})$/.exec(dateStr);
      if (m) {
        month = MONTH_MAP[m[1].toLowerCase()] || 0;
        day = Number(m[2]);
        year = Number(m[3]);
      }
    }
  }

  if (year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }
  return { year, month, day };
}

function canonicalizeForHmac(value, category) {
  const norm = normalizeText(String(value ?? '')).trim();
  switch (category) {
    case 'SSN':
    case 'PAN':
    case 'PHONE':
    case 'CVV':
      return norm.replace(/\D+/g, '');
    case 'IBAN':
    case 'MBI':
    case 'DEA':
    case 'ICD10':
    case 'MRN':
      return norm.replace(/[\s-]+/g, '').toUpperCase();
    case 'EMAIL':
    case 'PATIENT_NAME':
    case 'STREET_ADDRESS':
      return norm.replace(/\s+/g, ' ').toLowerCase();
    default:
      return norm;
  }
}

export function hmacToken(value, tenantSecret = DEFAULT_TENANT_SECRET, category = '') {
  const secret =
    typeof tenantSecret === 'string' && tenantSecret.length > 0
      ? tenantSecret
      : DEFAULT_TENANT_SECRET;
  const canonical = canonicalizeForHmac(value, category);
  const payload = category ? `${category}:${canonical}` : canonical;
  const digest = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');
  return `hmac:${digest.slice(0, 32)}`;
}

export function maskPreview(value, category) {
  const norm = normalizeText(String(value ?? '')).trim();
  const digits = norm.replace(/\D+/g, '');

  switch (category) {
    case 'SSN':
      return `***-**-${digits.slice(-4) || '****'}`;
    case 'MRN': {
      const compact = norm.replace(/^MRN[-:\s#]*/i, '').replace(/\s+/g, '');
      const tail = compact.length >= 3 ? compact.slice(-3) : '***';
      return `MRN-***${tail}`;
    }
    case 'MBI':
      return `****-***-${norm.replace(/[^A-Z0-9]/gi, '').slice(-4).toUpperCase() || '****'}`;
    case 'DEA':
      return `** *****${digits.slice(-2) || '**'}`;
    case 'CLINICAL_DATE': {
      const parsed = parseClinicalDate(norm);
      if (!parsed) {
        return '**/**/****';
      }
      const currentYear = new Date().getUTCFullYear();
      return currentYear - parsed.year >= 90 ? '**/**/****' : `**/**/${parsed.year}`;
    }
    case 'PATIENT_NAME': {
      const parts = norm.split(/\s+/).filter(Boolean);
      return parts.map((p) => `${p[0]}***`).join(' ') || '[NAME]';
    }
    case 'ICD10':
      return `${norm[0] || 'X'}**.*`;
    case 'PHONE':
      return `(***) ***-${digits.slice(-4) || '****'}`;
    case 'EMAIL': {
      const atIdx = norm.indexOf('@');
      if (atIdx <= 0) {
        return '***@***.***';
      }
      const domain = norm.slice(atIdx + 1);
      const tld = domain.includes('.') ? domain.slice(domain.lastIndexOf('.')) : '.***';
      return `${norm[0]}***@***${tld}`;
    }
    case 'STREET_ADDRESS':
      return '*** [Street Address Masked]';
    case 'PAN': {
      if (digits.length >= 13) {
        return `${digits.slice(0, 4)}-****-****-${digits.slice(-4)}`;
      }
      return '****-****-****';
    }
    case 'CVV':
      return 'CVV ***';
    case 'AWS_ACCESS_KEY':
      return `${norm.slice(0, 4)}************${norm.slice(-4)}`;
    case 'GITHUB_TOKEN':
      return `${norm.slice(0, 4)}************${norm.slice(-4)}`;
    case 'STRIPE_KEY':
      return `${norm.slice(0, 8)}********${norm.slice(-4)}`;
    case 'PEM_PRIVATE_KEY':
      return '-----BEGIN *** PRIVATE KEY-----';
    case 'JWT_TOKEN':
      return 'eyJ***...***';
    case 'DB_CONN_STRING': {
      const schemeIdx = norm.indexOf('://');
      const atIdx = norm.lastIndexOf('@');
      const scheme = schemeIdx > 0 ? norm.slice(0, schemeIdx) : 'db';
      const host = atIdx > 0 ? norm.slice(atIdx + 1).split(/[/?#]/)[0] : 'host';
      return `${scheme}://***:***@${host}`;
    }
    case 'IBAN': {
      const compact = norm.replace(/[\s-]+/g, '').toUpperCase();
      return `${compact.slice(0, 2)}** **** **** ${compact.slice(-4)}`;
    }
    case 'CUSTOM_PATTERN': {
      if (norm.length < 10) {
        return '[CUSTOM_MASKED]';
      }
      return `${norm.slice(0, 2)}***${norm.slice(-2)}`;
    }
    default:
      return '***';
  }
}

function buildStaticToken(category, rawMatch) {
  switch (category) {
    case 'SSN':
      return '[SSN_REDACTED]';
    case 'MBI':
      return '[MBI_REDACTED]';
    case 'DEA':
      return '[DEA_REDACTED]';
    case 'ICD10':
      return '[ICD10_REDACTED]';
    case 'PHONE':
      return '[PHONE_REDACTED]';
    case 'EMAIL':
      return '[EMAIL_REDACTED]';
    case 'STREET_ADDRESS':
      return '[ADDRESS_REDACTED]';
    case 'CLINICAL_DATE': {
      const parsed = parseClinicalDate(rawMatch);
      if (!parsed) {
        return '[YEAR_REDACTED]';
      }
      const currentYear = new Date().getUTCFullYear();
      return currentYear - parsed.year >= 90 ? '[YEAR_REDACTED]' : `[YEAR_${parsed.year}]`;
    }
    case 'PAN':
      return '[PAN_REDACTED]';
    case 'CVV':
      return '[CVV_REDACTED]';
    case 'AWS_ACCESS_KEY':
      return '[SECRET_AWS_REDACTED]';
    case 'GITHUB_TOKEN':
      return '[SECRET_GITHUB_REDACTED]';
    case 'STRIPE_KEY':
      return '[SECRET_STRIPE_REDACTED]';
    case 'PEM_PRIVATE_KEY':
      return '[SECRET_PEM_REDACTED]';
    case 'JWT_TOKEN':
      return '[SECRET_JWT_REDACTED]';
    case 'DB_CONN_STRING':
      return '[SECRET_DB_URI_REDACTED]';
    case 'IBAN':
      return '[IBAN_REDACTED]';
    default:
      return '[REDACTED]';
  }
}

function buildIgnoreSpans(text) {
  const spans = [];
  const patterns = [
    SAFE_HARBOR_PLACEHOLDER_RE,
    /\bhmac:[0-9a-f]{16,64}\b/gi,
    /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g,
    /\b[0-9a-fA-F]{40}\b/g,
    /\b[0-9a-fA-F]{64}\b/g,
    /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    /\bv?\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?\b/g,
  ];

  for (const baseRe of patterns) {
    const re = new RegExp(baseRe.source, baseRe.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      spans.push({ start: m.index, end: m.index + m[0].length });
    }
  }
  return spans;
}

function overlapsIgnoreSpan(start, end, ignoreSpans) {
  for (let i = 0; i < ignoreSpans.length; i += 1) {
    const ig = ignoreSpans[i];
    if (start >= ig.start && end <= ig.end) {
      return true;
    }
  }
  return false;
}

function detectInternal(rawText, options = {}) {
  const startTime = performance.now();
  const enabledSet = new Set(
    Array.isArray(options.enabledFrameworks) && options.enabledFrameworks.length > 0
      ? options.enabledFrameworks
      : ALL_FRAMEWORKS
  );
  const location = typeof options.location === 'string' && options.location ? options.location : 'Description';
  const tenantSecret = options.tenantSecret || DEFAULT_TENANT_SECRET;
  const detectedAt = options.detectedAt || new Date().toISOString();

  const { normalized, origStart, origEnd } = normalizeWithMap(rawText);
  if (!normalized) {
    return {
      matches: [],
      findings: [],
      frameworkCounts: { HIPAA: 0, PCI: 0, ISO27001: 0, GDPR: 0 },
      clean: true,
      normalizedLength: 0,
      durationMs: Number((performance.now() - startTime).toFixed(3)),
    };
  }

  const ignoreSpans = buildIgnoreSpans(normalized);
  const candidates = [];

  const pushCandidate = (framework, category, label, normStart, normEnd, rawSlice, customToken = null) => {
    if (!enabledSet.has(framework)) {
      return;
    }
    if (normStart < 0 || normEnd <= normStart || normEnd > normalized.length) {
      return;
    }
    if (overlapsIgnoreSpan(normStart, normEnd, ignoreSpans)) {
      return;
    }
    candidates.push({
      framework,
      category,
      label,
      normStart,
      normEnd,
      origStart: origStart[normStart],
      origEnd: origEnd[normEnd - 1],
      rawSlice,
      customToken,
      priority: CATEGORY_PRIORITY[category] || 10,
    });
  };

  /* -------------------- ISO 27001 / SOC 2 SECRETS -------------------- */
  if (enabledSet.has('ISO27001')) {
    // PEM Private Key (full block if END header present, else header line)
    const pemRe =
      /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----(?:[\s\S]{0,4096}?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----)?/g;
    let m;
    while ((m = pemRe.exec(normalized)) !== null) {
      pushCandidate('ISO27001', 'PEM_PRIVATE_KEY', 'PEM Private Key Material', m.index, m.index + m[0].length, m[0]);
    }

    // DB connection string with credentials
    const dbRe =
      /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/([^:\s/@]{1,64}):([^@\s/]{1,128})@[^\s"'<>]+)/gi;
    while ((m = dbRe.exec(normalized)) !== null) {
      const pass = m[3];
      if (/^(?:<[^>]+>|YOUR_PASSWORD|PASSWORD|CHANGEME|\*{3,}|\[.*\])$/i.test(pass)) {
        continue;
      }
      pushCandidate(
        'ISO27001',
        'DB_CONN_STRING',
        'Database Connection String with Credentials',
        m.index,
        m.index + m[1].length,
        m[1]
      );
    }

    // JWT Token (base64url JSON header + payload + signature)
    const jwtRe = /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})\b/g;
    while ((m = jwtRe.exec(normalized)) !== null) {
      pushCandidate('ISO27001', 'JWT_TOKEN', 'JSON Web Token (JWT)', m.index, m.index + m[1].length, m[1]);
    }

    // AWS Access Key ID
    const awsRe = /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g;
    while ((m = awsRe.exec(normalized)) !== null) {
      pushCandidate('ISO27001', 'AWS_ACCESS_KEY', 'AWS Access Key ID', m.index, m.index + m[1].length, m[1]);
    }

    // GitHub Personal Access Tokens
    const ghRe = /\b(gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g;
    while ((m = ghRe.exec(normalized)) !== null) {
      pushCandidate(
        'ISO27001',
        'GITHUB_TOKEN',
        'GitHub Personal Access Token',
        m.index,
        m.index + m[1].length,
        m[1]
      );
    }

    // Stripe Live Keys
    const stripeRe = /\b((?:sk|pk|rk)_live_[0-9A-Za-z]{16,128})\b/g;
    while ((m = stripeRe.exec(normalized)) !== null) {
      pushCandidate('ISO27001', 'STRIPE_KEY', 'Stripe Live API Key', m.index, m.index + m[1].length, m[1]);
    }
  }

  /* -------------------- GDPR (IBAN ISO 13616 MOD-97) -------------------- */
  if (enabledSet.has('GDPR')) {
    const ibanRe = /\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?)\b/g;
    let m;
    while ((m = ibanRe.exec(normalized)) !== null) {
      const candidate = m[1];
      if (isValidIban(candidate)) {
        pushCandidate(
          'GDPR',
          'IBAN',
          'International Bank Account Number (IBAN)',
          m.index,
          m.index + candidate.length,
          candidate
        );
      }
    }
  }

  /* -------------------- PCI-DSS (LUHN PAN + CVV) -------------------- */
  let hasCardContext = /\b(?:visa|mastercard|amex|american\s+express|discover|card\s*(?:number|no\.?|#|ending|pan)|credit\s+card|debit\s+card|co-?pay\s+card|pan|expir(?:y|ation)|billing\s+card)\b/i.test(
    normalized
  );

  if (enabledSet.has('PCI')) {
    const panRe = /(?<![A-Za-z0-9-])(\d(?:[\s.-]?\d){12,18})(?![A-Za-z0-9-])/g;
    let m;
    while ((m = panRe.exec(normalized)) !== null) {
      const rawPan = m[1];
      const digits = rawPan.replace(/\D+/g, '');
      const hasMixedSeparators = /[\s]/.test(rawPan) && /[-]/.test(rawPan);
      if (!hasMixedSeparators && isValidCardBin(digits) && isLuhnValid(digits)) {
        hasCardContext = true;
        pushCandidate(
          'PCI',
          'PAN',
          'Credit Card PAN (Luhn verified)',
          m.index,
          m.index + rawPan.length,
          rawPan
        );
      }
    }

    const cvvExplicitRe = /\b(CVV2?|CVC2?)\s*(?:code)?\s*(?:is|=|:|#)?\s*(\d{3,4})\b/gi;
    while ((m = cvvExplicitRe.exec(normalized)) !== null) {
      const fullStart = m.index;
      const code = m[2];
      const codeOffset = m[0].lastIndexOf(code);
      pushCandidate(
        'PCI',
        'CVV',
        'Card Security Code (CVV/CVC)',
        fullStart + codeOffset,
        fullStart + codeOffset + code.length,
        code
      );
    }

    if (hasCardContext) {
      const secCodeRe = /\b(?:card\s+security\s+code|security\s+code|cid)\s*(?:is|=|:|#)?\s*(\d{3,4})\b/gi;
      while ((m = secCodeRe.exec(normalized)) !== null) {
        const code = m[1];
        const codeOffset = m[0].lastIndexOf(code);
        pushCandidate(
          'PCI',
          'CVV',
          'Card Security Code (CVV/CVC)',
          m.index + codeOffset,
          m.index + codeOffset + code.length,
          code
        );
      }
    }
  }

  /* -------------------- HIPAA 18 SAFE HARBOR -------------------- */
  if (enabledSet.has('HIPAA')) {
    let m;

    // 1. SSN with explicit context (supports hyphen, space, dot, or contiguous 9 digits)
    const ssnContextRe =
      /\b(?:SSN|Social\s+Security(?:\s+(?:Number|No\.?|#))?)\s*[:=#-]?\s*(\d{3})[\s.-]?(\d{2})[\s.-]?(\d{4})\b/gi;
    while ((m = ssnContextRe.exec(normalized)) !== null) {
      if (isValidSsnParts(m[1], m[2], m[3])) {
        const tokenRe = new RegExp(`${m[1]}[\\s.-]?${m[2]}[\\s.-]?${m[3]}`);
        const sub = tokenRe.exec(m[0]);
        if (sub) {
          const s = m.index + sub.index;
          pushCandidate('HIPAA', 'SSN', 'Social Security Number', s, s + sub[0].length, sub[0]);
        }
      }
    }

    // 2. Standalone hyphenated SSN (strict SSA area/group/serial check)
    const ssnStandaloneRe = /(?<![A-Za-z0-9.-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9-])/g;
    while ((m = ssnStandaloneRe.exec(normalized)) !== null) {
      if (isValidSsnParts(m[1], m[2], m[3])) {
        pushCandidate('HIPAA', 'SSN', 'Social Security Number', m.index, m.index + m[0].length, m[0]);
      }
    }

    // 3. MRN (explicit MRN- prefix with >= 5 digits, or Medical Record # / Number)
    const mrnPrefixRe = /\b(MRN[-:\s#]*[A-Z]{0,2}\d{5,12})\b/gi;
    while ((m = mrnPrefixRe.exec(normalized)) !== null) {
      pushCandidate('HIPAA', 'MRN', 'Medical Record Number', m.index, m.index + m[1].length, m[1]);
    }

    const mrnLabelRe =
      /\b(?:Medical\s+Record(?:\s+(?:Number|No\.?|ID|#))?|Med\s+Rec(?:\s+(?:No\.?|#))?)\s*[:#-]?\s*(MRN[-:\s#]*)?([A-Z]{0,3}-?\d{4,12})\b/gi;
    while ((m = mrnLabelRe.exec(normalized)) !== null) {
      const value = `${m[1] || ''}${m[2]}`;
      const offset = m[0].lastIndexOf(value);
      pushCandidate(
        'HIPAA',
        'MRN',
        'Medical Record Number',
        m.index + offset,
        m.index + offset + value.length,
        value
      );
    }

    // 4. Medicare Beneficiary Identifier (CMS MBI 11-char strict alphabet)
    const mbiHyphenRe =
      /\b([1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-[AC-HJKMNPQRT-Y]{2}[0-9]{2})\b/g;
    while ((m = mbiHyphenRe.exec(normalized)) !== null) {
      pushCandidate(
        'HIPAA',
        'MBI',
        'Medicare Beneficiary Identifier',
        m.index,
        m.index + m[1].length,
        m[1]
      );
    }

    const mbiContextRe =
      /\b(?:MBI|Medicare(?:\s+(?:Beneficiary\s+)?(?:ID|Number|#))?|CMS\s+ID)\s*[:#-]?\s*([1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y]{2}[0-9]{2})\b/gi;
    while ((m = mbiContextRe.exec(normalized)) !== null) {
      const value = m[1];
      const offset = m[0].lastIndexOf(value);
      pushCandidate(
        'HIPAA',
        'MBI',
        'Medicare Beneficiary Identifier',
        m.index + offset,
        m.index + offset + value.length,
        value
      );
    }

    // 5. DEA Prescriber Number (with official DEA checksum + clinical/DEA context)
    const deaContextRe =
      /\b(?:DEA(?:\s*(?:Number|No\.?|ID|#))?|Prescriber(?:\s+DEA)?|Rx\s+DEA)\s*[:#-]?\s*([ABCDEFGHJKLMPRSTUX][A-Z9]\d{7})\b/gi;
    while ((m = deaContextRe.exec(normalized)) !== null) {
      const value = m[1];
      if (isValidDeaNumber(value)) {
        const offset = m[0].lastIndexOf(value);
        pushCandidate(
          'HIPAA',
          'DEA',
          'DEA Prescriber Number',
          m.index + offset,
          m.index + offset + value.length,
          value
        );
      }
    }

    // 6. Clinical DOB / Patient Dates with explicit clinical context
    const clinicalDateRe =
      /(?:\b(?:DOB|D\.O\.B\.|Date\s+of\s+Birth|Birth\s*Date|Born(?:\s+on)?|Admitted(?:\s+on)?|Admission(?:\s+Date)?|Discharged(?:\s+on)?|Discharge(?:\s+Date)?|Date\s+of\s+(?:Service|Death|Visit|Procedure)|Service\s+Date|DOS|DOD)\b(?:\s*[:=\-,]\s*|\s+))((?:\d{1,2}[/-]\d{1,2}[/-]\d{4})|(?:\d{4}[/-]\d{1,2}[/-]\d{1,2})|(?:(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}))/gi;
    while ((m = clinicalDateRe.exec(normalized)) !== null) {
      const dateStr = m[1];
      if (parseClinicalDate(dateStr)) {
        const offset = m[0].lastIndexOf(dateStr);
        pushCandidate(
          'HIPAA',
          'CLINICAL_DATE',
          'Clinical DOB / Patient Date',
          m.index + offset,
          m.index + offset + dateStr.length,
          dateStr
        );
      }
    }

    // 7. Labeled Patient Name (strictly labeled to prevent flagging engineer names)
    const patientNameRe =
      /\b(?:Patient(?:\s+Name)?|Pt\.?\s+Name|Beneficiary(?:\s+Name)?|Claimant(?:\s+Name)?|Member(?:\s+Name)?)\s*[:\-]\s*([A-Z][a-z'-]{1,24}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z'-]{1,24})\b/g;
    while ((m = patientNameRe.exec(normalized)) !== null) {
      const name = m[1];
      const words = name.split(/\s+/).map((w) => w.replace(/\.$/, '').toLowerCase());
      if (words.some((w) => PATIENT_NAME_STOPWORDS.has(w))) {
        continue;
      }
      const offset = m[0].lastIndexOf(name);
      pushCandidate(
        'HIPAA',
        'PATIENT_NAME',
        'Labeled Patient Name',
        m.index + offset,
        m.index + offset + name.length,
        name
      );
    }

    // 8. Clinical ICD-10 Diagnosis Code
    const icdExplicitRe =
      /\b(?:ICD-?10(?:\s*code)?|Diagnosis(?:\s*code)?|Dx)\s*[:#-]?\s*([A-TV-Z]\d{2}(?:\.[0-9A-TV-Z]{1,4})?)\b/gi;
    while ((m = icdExplicitRe.exec(normalized)) !== null) {
      const code = m[1].toUpperCase();
      const offset = m[0].lastIndexOf(m[1]);
      pushCandidate(
        'HIPAA',
        'ICD10',
        'ICD-10 Diagnosis Code',
        m.index + offset,
        m.index + offset + m[1].length,
        code
      );
    }

    const icdContextualRe = /\b([A-TV-Z]\d{2}\.[0-9A-TV-Z]{1,4})\b/g;
    while ((m = icdContextualRe.exec(normalized)) !== null) {
      const code = m[1];
      const winStart = Math.max(0, m.index - 80);
      const winEnd = Math.min(normalized.length, m.index + code.length + 80);
      const windowText = normalized.slice(winStart, winEnd);
      const hasClinicalCue =
        /\b(?:icd-?10|diagnosis|diagnosed|dx|clinical|patient|presenting|symptom|condition|diabetes|hypertension|asthma|fracture|billing\s+code|encounter|discharge|admitted|ward|clinic)\b/i.test(
          windowText
        );
      const looksLikeVersion =
        code.startsWith('V') && /\b(?:version|release|build|upgrade|api|sdk)\b/i.test(windowText);
      if (hasClinicalCue && !looksLikeVersion) {
        pushCandidate(
          'HIPAA',
          'ICD10',
          'ICD-10 Diagnosis Code',
          m.index,
          m.index + code.length,
          code
        );
      }
    }

    // 9. Phone / Fax Numbers
    const phoneStandaloneRe =
      /(?<![A-Za-z0-9.-])((?:\+?1[\s-])?(?:\([2-9]\d{2}\)\s*|[2-9]\d{2}[\s-])[2-9]\d{2}[\s-]\d{4})(?![A-Za-z0-9.-])/g;
    while ((m = phoneStandaloneRe.exec(normalized)) !== null) {
      const rawPhone = m[1];
      // Guard against spaced triples inside timestamps/IDs unless formatted with parens/dash or phone label
      const hasHyphenOrParen = /[-()]/.test(rawPhone);
      const winStart = Math.max(0, m.index - 32);
      const hasPhoneCue = /\b(?:phone|tel|telephone|fax|mobile|cell|call|callback|contact)\b/i.test(
        normalized.slice(winStart, m.index)
      );
      if (hasHyphenOrParen || hasPhoneCue) {
        pushCandidate('HIPAA', 'PHONE', 'Phone / Fax Number', m.index, m.index + rawPhone.length, rawPhone);
      }
    }

    const phoneContextRe =
      /\b(?:Phone|Tel|Telephone|Fax|Mobile|Cell|Callback)\s*[:#-]?\s*(\+?\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]\d{3,4}[\s.-]\d{4})\b/gi;
    while ((m = phoneContextRe.exec(normalized)) !== null) {
      const rawPhone = m[1];
      const offset = m[0].lastIndexOf(rawPhone);
      pushCandidate(
        'HIPAA',
        'PHONE',
        'Phone / Fax Number',
        m.index + offset,
        m.index + offset + rawPhone.length,
        rawPhone
      );
    }

    // 10. Personal Email Address (with CI/system bot and URI-placeholder exclusion)
    const emailRe = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12})\b/g;
    while ((m = emailRe.exec(normalized)) !== null) {
      const localPart = m[1].toLowerCase();
      const domainPart = m[2].toLowerCase();
      const beforeEmail = normalized.slice(Math.max(0, m.index - 40), m.index);
      if (/:\/\/[^/\s]*:$/.test(beforeEmail)) {
        continue;
      }
      if (
        SYSTEM_EMAIL_PREFIXES.has(localPart) ||
        SYSTEM_EMAIL_DOMAINS.has(domainPart) ||
        domainPart.endsWith('.local') ||
        domainPart.endsWith('.internal')
      ) {
        continue;
      }
      pushCandidate('HIPAA', 'EMAIL', 'Email Address', m.index, m.index + m[0].length, m[0]);
    }

    // 11. Street Address
    const addressRe =
      /\b(\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Z][a-zA-Z0-9.'-]+(?:\s+[A-Z][a-zA-Z0-9.'-]+){0,3}\s+(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Road|Rd\.?|Lane|Ln\.?|Court|Ct\.?|Way|Parkway|Pkwy\.?|Circle|Cir\.?|Terrace|Ter\.?|Place|Pl\.?)(?:\s+(?:NE|NW|SE|SW|N|S|E|W))?(?:\s*,?\s*(?:Apt\.?|Suite|Ste\.?|Unit|#)\s*[A-Za-z0-9-]+)?(?:\s*,\s*[A-Z][a-zA-Z.'-]+(?:\s+[A-Z][a-zA-Z.'-]+){0,2}\s*,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?)(?=\s|$|[,.;:)\]])/g;
    while ((m = addressRe.exec(normalized)) !== null) {
      const addr = m[1];
      // Prevent matching doctor titles like "2 John Dr. Smith"
      if (/\bDr\.?$/.test(addr) && /^\s+[A-Z][a-z]+/.test(normalized.slice(m.index + addr.length))) {
        continue;
      }
      pushCandidate('HIPAA', 'STREET_ADDRESS', 'Street Address', m.index, m.index + addr.length, addr);
    }
  }

  /* -------------------- CUSTOM ORG PATTERNS -------------------- */
  if (Array.isArray(options.customPatterns) && options.customPatterns.length > 0) {
    for (const rawPattern of options.customPatterns) {
      if (!rawPattern || rawPattern.enabled === false) {
        continue;
      }
      const checked = validateCustomPattern(rawPattern);
      if (!checked.valid) {
        continue;
      }
      const pat = checked.pattern;
      if (!enabledSet.has(pat.framework)) {
        continue;
      }
      try {
        const re = new RegExp(pat.regex, 'g');
        let m;
        let guard = 0;
        while ((m = re.exec(normalized)) !== null && guard < 100) {
          guard += 1;
          if (!m[0] || m[0].length === 0) {
            re.lastIndex += 1;
            continue;
          }
          pushCandidate(
            pat.framework,
            'CUSTOM_PATTERN',
            pat.name,
            m.index,
            m.index + m[0].length,
            m[0],
            pat.token
          );
        }
      } catch {
        // Ignore invalid custom pattern at scan time
      }
    }
  }

  // Resolve overlapping spans: highest priority first, then longest span, then earliest start
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) {
      return b.priority - a.priority;
    }
    const lenDiff = b.normEnd - b.normStart - (a.normEnd - a.normStart);
    if (lenDiff !== 0) {
      return lenDiff;
    }
    return a.normStart - b.normStart;
  });

  const accepted = [];
  for (const cand of candidates) {
    const overlaps = accepted.some(
      (existing) => !(cand.normEnd <= existing.normStart || cand.normStart >= existing.normEnd)
    );
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.origStart - b.origStart);

  // Assign deterministic Safe Harbor tokens across the scan (or shared tokenState across ADF nodes)
  const tokenState = options._tokenState || {
    patientMap: new Map(),
    mrnMap: new Map(),
  };

  const frameworkCounts = { HIPAA: 0, PCI: 0, ISO27001: 0, GDPR: 0 };
  const matches = [];
  const findings = [];

  for (let idx = 0; idx < accepted.length; idx += 1) {
    const item = accepted[idx];
    const tokenDigest = hmacToken(item.rawSlice, tenantSecret, item.category);
    const preview = maskPreview(item.rawSlice, item.category);
    let redactedToken;

    if (item.category === 'PATIENT_NAME') {
      const key = canonicalizeForHmac(item.rawSlice, 'PATIENT_NAME');
      if (!tokenState.patientMap.has(key)) {
        tokenState.patientMap.set(key, `[PATIENT_${tokenState.patientMap.size + 1}]`);
      }
      redactedToken = tokenState.patientMap.get(key);
    } else if (item.category === 'MRN') {
      const key = canonicalizeForHmac(item.rawSlice, 'MRN');
      if (!tokenState.mrnMap.has(key)) {
        tokenState.mrnMap.set(key, `[MRN_${tokenState.mrnMap.size + 1}]`);
      }
      redactedToken = tokenState.mrnMap.get(key);
    } else if (item.customToken) {
      redactedToken = item.customToken;
    } else {
      redactedToken = buildStaticToken(item.category, item.rawSlice);
    }

    frameworkCounts[item.framework] += 1;

    const finding = {
      id: `f-${item.framework.toLowerCase()}-${item.category.toLowerCase()}-${idx + 1}-${tokenDigest.slice(5, 11)}`,
      framework: item.framework,
      category: item.category,
      label: item.label,
      location,
      maskedPreview: preview,
      tokenHmac: tokenDigest,
      status: 'OPEN',
      redactedToken,
      detectedAt,
    };

    findings.push(finding);
    matches.push({
      finding,
      origStart: item.origStart,
      origEnd: item.origEnd,
      redactedToken,
    });
  }

  return {
    matches,
    findings,
    frameworkCounts,
    clean: findings.length === 0,
    normalizedLength: normalized.length,
    durationMs: Number((performance.now() - startTime).toFixed(3)),
  };
}

/**
 * Deterministic multi-framework compliance scanner.
 * Returns zero-raw-PHI ComplianceFinding objects with masked previews and salted HMAC digests.
 */
export function scanText(text, options = {}) {
  const result = detectInternal(text, options);
  return {
    findings: result.findings,
    frameworkCounts: result.frameworkCounts,
    clean: result.clean,
    normalizedLength: result.normalizedLength,
    durationMs: result.durationMs,
  };
}

/**
 * Replaces detected identifiers with HIPAA Safe Harbor placeholders and runs a
 * mandatory POST-REDACTION SELF-CHECK that fails closed if any rule still fires.
 */
export function deidentifyText(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return {
      text: typeof text === 'string' ? text : '',
      redactedText: typeof text === 'string' ? text : '',
      changed: false,
      redactedCount: 0,
      tokensApplied: [],
      findings: [],
      selfCheckPassed: true,
      failedClosed: false,
      residualCount: 0,
    };
  }

  const tokenState = options._tokenState || {
    patientMap: new Map(),
    mrnMap: new Map(),
  };

  const applyPass = (inputText) => {
    const detected = detectInternal(inputText, { ...options, _tokenState: tokenState });
    if (detected.matches.length === 0) {
      return { output: inputText, detected };
    }
    let output = '';
    let cursor = 0;
    for (const m of detected.matches) {
      output += inputText.slice(cursor, m.origStart);
      output += m.redactedToken;
      cursor = m.origEnd;
    }
    output += inputText.slice(cursor);
    return { output, detected };
  };

  const pass1 = applyPass(text);
  const allFindings = [...pass1.detected.findings];
  const allTokens = pass1.detected.matches.map((m) => m.redactedToken);
  let candidateText = pass1.output;

  // Optional second pass if replacing a higher-priority span uncovered a nested adjacent pattern
  if (pass1.detected.matches.length > 0) {
    const pass2 = applyPass(candidateText);
    if (pass2.detected.matches.length > 0) {
      candidateText = pass2.output;
      allFindings.push(...pass2.detected.findings);
      allTokens.push(...pass2.detected.matches.map((m) => m.redactedToken));
    }
  }

  // Mandatory POST-REDACTION SELF-CHECK: fail closed if any rule still triggers
  const postCheck =
    typeof options._postCheckOverride === 'function'
      ? options._postCheckOverride(candidateText)
      : scanText(candidateText, options);

  if (postCheck && Array.isArray(postCheck.findings) && postCheck.findings.length > 0) {
    const failClosedText = '[CORDON_FAIL_CLOSED_REDACTION_REQUIRED]';
    return {
      text: failClosedText,
      redactedText: failClosedText,
      changed: true,
      redactedCount: allFindings.length,
      tokensApplied: Array.from(new Set(allTokens)),
      findings: allFindings,
      selfCheckPassed: false,
      failedClosed: true,
      residualCount: postCheck.findings.length,
    };
  }

  return {
    text: candidateText,
    redactedText: candidateText,
    changed: candidateText !== text,
    redactedCount: allFindings.length,
    tokensApplied: Array.from(new Set(allTokens)),
    findings: allFindings,
    selfCheckPassed: true,
    failedClosed: false,
    residualCount: 0,
  };
}

/**
 * Extracts plain text from Atlassian Document Format (ADF) JSON or raw strings.
 */
export function extractAdfText(adfDoc) {
  if (!adfDoc) {
    return '';
  }
  if (typeof adfDoc === 'string') {
    return adfDoc;
  }
  const chunks = [];
  const walk = (node) => {
    if (!node || typeof node !== 'object') {
      return;
    }
    if (node.type === 'text' && typeof node.text === 'string') {
      chunks.push(node.text);
      if (Array.isArray(node.marks)) {
        for (const mark of node.marks) {
          if (mark?.type === 'link' && typeof mark.attrs?.href === 'string') {
            const href = mark.attrs.href;
            if (!node.text.includes(href)) {
              chunks.push(` ${href}`);
            }
          }
        }
      }
      return;
    }
    if (node.type === 'hardBreak') {
      chunks.push('\n');
      return;
    }
    if (Array.isArray(node.content)) {
      for (const child of node.content) {
        walk(child);
      }
      if (
        node.type === 'paragraph' ||
        node.type === 'heading' ||
        node.type === 'listItem' ||
        node.type === 'codeBlock' ||
        node.type === 'blockquote' ||
        node.type === 'tableRow'
      ) {
        chunks.push('\n');
      }
    }
  };
  walk(adfDoc);
  return chunks.join('').trim();
}

/**
 * Redacts all sensitive text nodes and link hrefs inside a Jira ADF document
 * using a shared Safe Harbor token map and mandatory post-redaction self-check.
 */
export function redactAdfDocument(adfDoc, options = {}) {
  const tokenState = options._tokenState || {
    patientMap: new Map(),
    mrnMap: new Map(),
  };

  if (typeof adfDoc === 'string') {
    const res = deidentifyText(adfDoc, { ...options, _tokenState: tokenState });
    return {
      adf: res.redactedText,
      changed: res.changed,
      redactedCount: res.redactedCount,
      tokensApplied: res.tokensApplied,
      findings: res.findings,
      selfCheckPassed: res.selfCheckPassed,
      failedClosed: res.failedClosed,
    };
  }

  if (!adfDoc || typeof adfDoc !== 'object') {
    return {
      adf: adfDoc,
      changed: false,
      redactedCount: 0,
      tokensApplied: [],
      findings: [],
      selfCheckPassed: true,
      failedClosed: false,
    };
  }

  const cloned = structuredClone(adfDoc);
  const findings = [];
  const tokensSet = new Set();
  let changed = false;
  let failedClosed = false;

  const walkAndRedact = (node) => {
    if (!node || typeof node !== 'object') {
      return;
    }
    if (node.type === 'text' && typeof node.text === 'string') {
      const res = deidentifyText(node.text, { ...options, _tokenState: tokenState });
      if (res.changed) {
        node.text = res.redactedText;
        changed = true;
      }
      if (res.failedClosed) {
        failedClosed = true;
      }
      findings.push(...res.findings);
      for (const tok of res.tokensApplied) {
        tokensSet.add(tok);
      }
      if (Array.isArray(node.marks)) {
        for (const mark of node.marks) {
          if (mark?.type === 'link' && typeof mark.attrs?.href === 'string') {
            const hrefRes = deidentifyText(mark.attrs.href, { ...options, _tokenState: tokenState });
            if (hrefRes.changed) {
              mark.attrs.href = hrefRes.redactedText;
              changed = true;
            }
            if (hrefRes.failedClosed) {
              failedClosed = true;
            }
          }
        }
      }
      return;
    }
    if (Array.isArray(node.content)) {
      for (const child of node.content) {
        walkAndRedact(child);
      }
      // Handle identifiers split across adjacent styled text nodes within the same paragraph
      if (node.type === 'paragraph' && node.content.length > 1) {
        const paraPlain = extractAdfText(node);
        const paraCheck = scanText(paraPlain, options);
        if (paraCheck.findings.length > 0) {
          const paraRedacted = deidentifyText(paraPlain, { ...options, _tokenState: tokenState });
          node.content = [{ type: 'text', text: paraRedacted.redactedText }];
          changed = true;
          if (paraRedacted.failedClosed) {
            failedClosed = true;
          }
          findings.push(...paraRedacted.findings);
          for (const tok of paraRedacted.tokensApplied) {
            tokensSet.add(tok);
          }
        }
      }
    }
  };

  walkAndRedact(cloned);

  // Full-document post-redaction self-check across concatenated text nodes
  const finalPlain = extractAdfText(cloned);
  const docRecheck =
    typeof options._postCheckOverride === 'function'
      ? options._postCheckOverride(finalPlain)
      : scanText(finalPlain, options);

  if (failedClosed || (docRecheck && Array.isArray(docRecheck.findings) && docRecheck.findings.length > 0)) {
    const safeFailClosedAdf = {
      type: 'doc',
      version: 1,
      content: [
        {
          type: 'paragraph',
          content: [{ type: 'text', text: '[CORDON_FAIL_CLOSED_REDACTION_REQUIRED]' }],
        },
      ],
    };
    return {
      adf: safeFailClosedAdf,
      changed: true,
      redactedCount: findings.length,
      tokensApplied: Array.from(tokensSet),
      findings,
      selfCheckPassed: false,
      failedClosed: true,
    };
  }

  return {
    adf: cloned,
    changed,
    redactedCount: findings.length,
    tokensApplied: Array.from(tokensSet),
    findings,
    selfCheckPassed: true,
    failedClosed: false,
  };
}
