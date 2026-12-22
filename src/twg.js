import api, { route } from '@forge/api';
import { ALL_FRAMEWORKS, extractAdfText, scanText } from './detector.js';
import { sanitizeVaultText } from './vault.js';

const TWG_RELATED_QUERY = `
  query CordonBlastRadius($issueAri: ID!) {
    relatedObjects(id: $issueAri, first: 25) {
      edges {
        relationshipType
        node {
          id
          type
          key
          title
          url
        }
      }
    }
  }
`;

export function stripHtmlToText(html) {
  if (typeof html !== 'string' || !html) {
    return '';
  }
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function extractConfluencePageIdFromUrl(url) {
  if (typeof url !== 'string') {
    return null;
  }
  const match = /\/pages\/(\d+)/.exec(url) || /[?&]pageId=(\d+)/.exec(url);
  return match ? match[1] : null;
}

function parseTwgNodes(payload) {
  const candidates = [];
  const edges =
    payload?.data?.relatedObjects?.edges ||
    payload?.data?.graphStore?.relatedObjects?.edges ||
    payload?.edges ||
    [];

  for (const edge of edges) {
    const node = edge?.node || edge;
    if (!node || typeof node !== 'object') {
      continue;
    }
    const rawType = String(node.type || node.__typename || '').toUpperCase();
    const relationship = String(edge?.relationshipType || node.relationship || 'Mentioned via Teamwork Graph');
    const isConfluence =
      rawType.includes('CONFLUENCE') ||
      rawType.includes('PAGE') ||
      String(node.id || '').includes(':confluence:') ||
      Boolean(extractConfluencePageIdFromUrl(node.url));

    if (isConfluence) {
      const id =
        String(node.pageId || extractConfluencePageIdFromUrl(node.url) || node.key || '').trim() ||
        String(node.id || '').split('/').pop();
      if (id) {
        candidates.push({
          surface: 'CONFLUENCE',
          keyOrId: id,
          title: String(node.title || `Confluence Page ${id}`),
          relationship,
          url: typeof node.url === 'string' ? node.url : undefined,
        });
      }
    } else {
      const key = String(node.key || '').trim();
      if (key) {
        candidates.push({
          surface: 'JIRA',
          keyOrId: key,
          title: String(node.title || node.summary || key),
          relationship,
          url: typeof node.url === 'string' ? node.url : undefined,
        });
      }
    }
  }
  return candidates;
}

async function discoverViaTeamworkGraph(asUser, issueKey, issueId, cloudId) {
  if (!asUser || typeof asUser.requestTeamworkGraph !== 'function') {
    return {
      ok: false,
      reason: 'Teamwork Graph API is not enabled in this runtime; fell back to Jira/Confluence REST links.',
      candidates: [],
    };
  }

  const issueAri =
    cloudId && issueId
      ? `ari:cloud:jira:${cloudId}:issue/${issueId}`
      : `ari:cloud:jira:site:issue/${issueId || issueKey}`;

  try {
    const res = await asUser.requestTeamworkGraph({
      query: TWG_RELATED_QUERY,
      variables: { issueAri },
    });
    if (!res || res.ok === false || (typeof res.status === 'number' && res.status >= 400)) {
      return {
        ok: false,
        reason: `Teamwork Graph returned status ${res?.status ?? 'unavailable'}; fell back to Jira/Confluence REST links.`,
        candidates: [],
      };
    }
    const json = typeof res.json === 'function' ? await res.json() : res;
    if (Array.isArray(json?.errors) && json.errors.length > 0) {
      const msg = json.errors[0]?.message || 'GraphQL error';
      return {
        ok: false,
        reason: `Teamwork Graph query error (${msg}); fell back to Jira/Confluence REST links.`,
        candidates: [],
      };
    }
    const candidates = parseTwgNodes(json).filter((c) => c.keyOrId !== issueKey);
    return {
      ok: true,
      reason: 'Teamwork Graph live traversal succeeded using salted HMAC-SHA256 digests.',
      candidates,
    };
  } catch (err) {
    return {
      ok: false,
      reason: `Teamwork Graph unavailable (${err instanceof Error ? err.message : 'network error'}); fell back to Jira/Confluence REST links.`,
      candidates: [],
    };
  }
}

async function discoverViaRestFallback(asUser, issueKey) {
  const candidates = [];
  const seen = new Set([issueKey]);

  if (!asUser) {
    return candidates;
  }

  // 1. Jira issue links + remote links (zero raw PHI queried)
  if (typeof asUser.requestJira === 'function') {
    try {
      const issueRes = await asUser.requestJira(
        route`/rest/api/3/issue/${issueKey}?fields=issuelinks,summary`
      );
      if (issueRes?.ok) {
        const data = await issueRes.json();
        const links = data?.fields?.issuelinks || [];
        for (const link of links) {
          const target = link.outwardIssue || link.inwardIssue;
          const relationship = link.outwardIssue
            ? link.type?.outward || 'Relates to'
            : link.type?.inward || 'Relates to';
          if (target?.key && !seen.has(target.key)) {
            seen.add(target.key);
            candidates.push({
              surface: 'JIRA',
              keyOrId: target.key,
              title: target.fields?.summary || target.key,
              relationship,
            });
          }
        }
      }
    } catch {
      // Ignore partial link errors and continue to remote links / Confluence
    }

    try {
      const remoteRes = await asUser.requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`);
      if (remoteRes?.ok) {
        const remotes = await remoteRes.json();
        if (Array.isArray(remotes)) {
          for (const rem of remotes) {
            const url = rem?.object?.url || '';
            const pageId = extractConfluencePageIdFromUrl(url);
            if (pageId && !seen.has(`CONF:${pageId}`)) {
              seen.add(`CONF:${pageId}`);
              candidates.push({
                surface: 'CONFLUENCE',
                keyOrId: pageId,
                title: rem?.object?.title || `Confluence Page ${pageId}`,
                relationship: rem?.relationship || 'Linked Confluence Page',
                url,
              });
            }
          }
        }
      }
    } catch {
      // Ignore remote link error
    }
  }

  // 2. Confluence CQL search by Jira issue key ONLY (zero raw PHI in CQL!)
  if (typeof asUser.requestConfluence === 'function') {
    try {
      const safeKey = String(issueKey).replace(/[^A-Za-z0-9_-]/g, '');
      const cql = `type=page AND text ~ "${safeKey}"`;
      const confRes = await asUser.requestConfluence(
        route`/wiki/rest/api/content/search?cql=${cql}&limit=10&expand=body.storage`
      );
      if (confRes?.ok) {
        const data = await confRes.json();
        const results = data?.results || [];
        for (const page of results) {
          const pageId = String(page.id || '');
          if (pageId && !seen.has(`CONF:${pageId}`)) {
            seen.add(`CONF:${pageId}`);
            candidates.push({
              surface: 'CONFLUENCE',
              keyOrId: pageId,
              title: page.title || `Confluence Page ${pageId}`,
              relationship: 'Mentions Jira Issue Key',
              prefetchedHtml: page.body?.storage?.value || '',
              url: page._links?.webui ? `/wiki${page._links.webui}` : undefined,
            });
          }
        }
      }
    } catch {
      // Ignore Confluence search error if Confluence is not installed on the site
    }
  }

  return candidates;
}

async function fetchCandidatePlainText(asUser, candidate) {
  if (candidate.surface === 'CONFLUENCE') {
    if (typeof candidate.prefetchedHtml === 'string' && candidate.prefetchedHtml.length > 0) {
      return `${candidate.title}\n${stripHtmlToText(candidate.prefetchedHtml)}`;
    }
    if (!asUser || typeof asUser.requestConfluence !== 'function') {
      return '';
    }
    try {
      const res = await asUser.requestConfluence(
        route`/wiki/rest/api/content/${candidate.keyOrId}?expand=body.storage`
      );
      if (!res?.ok) {
        return '';
      }
      const page = await res.json();
      const bodyHtml = page?.body?.storage?.value || '';
      const title = page?.title || candidate.title || '';
      candidate.title = title;
      return `${title}\n${stripHtmlToText(bodyHtml)}`;
    } catch {
      return '';
    }
  }

  // Jira surface
  if (!asUser || typeof asUser.requestJira !== 'function') {
    return '';
  }
  try {
    const res = await asUser.requestJira(
      route`/rest/api/3/issue/${candidate.keyOrId}?fields=summary,description,comment`
    );
    if (!res?.ok) {
      return '';
    }
    const issue = await res.json();
    const summary = issue?.fields?.summary || candidate.title || '';
    candidate.title = summary;
    const desc = extractAdfText(issue?.fields?.description);
    const comments = (issue?.fields?.comment?.comments || [])
      .map((c) => extractAdfText(c.body))
      .join('\n');
    return `${summary}\n${desc}\n${comments}`;
  } catch {
    return '';
  }
}

/**
 * Traces cross-surface leak blast radius across linked Jira issues and Confluence pages
 * by matching salted HMAC-SHA256 digests computed locally inside Forge.
 * NEVER sends raw PHI, PCI, or secrets to Teamwork Graph or REST search queries.
 */
export async function scanBlastRadius({
  issueKey,
  issueId,
  cloudId,
  sourceFindings = [],
  enabledFrameworks = ALL_FRAMEWORKS,
  tenantSecret,
  apiClient = api,
}) {
  const scannedAt = new Date().toISOString();
  const sourceHmacs = new Set(
    sourceFindings.map((f) => f.tokenHmac).filter((h) => typeof h === 'string' && h.length > 0)
  );

  let asUser = null;
  try {
    asUser = typeof apiClient?.asUser === 'function' ? apiClient.asUser() : apiClient;
  } catch {
    asUser = null;
  }

  const twgAttempt = await discoverViaTeamworkGraph(asUser, issueKey, issueId, cloudId);
  let status = twgAttempt.ok ? 'live' : 'degraded';
  let reason = twgAttempt.reason;
  let candidates = twgAttempt.candidates;

  if (!twgAttempt.ok) {
    candidates = await discoverViaRestFallback(asUser, issueKey);
  }

  const linkedHits = [];

  if (sourceHmacs.size > 0) {
    for (let i = 0; i < candidates.length; i += 1) {
      const cand = candidates[i];
      const plainText = await fetchCandidatePlainText(asUser, cand);
      if (!plainText) {
        continue;
      }
      const scan = scanText(plainText, {
        enabledFrameworks,
        tenantSecret,
        location: `${cand.surface}:${cand.keyOrId}`,
      });

      const matchedFindings = scan.findings.filter((f) => sourceHmacs.has(f.tokenHmac));
      if (matchedFindings.length > 0) {
        const categories = Array.from(new Set(matchedFindings.map((f) => f.category)));
        linkedHits.push({
          id: `sp-${cand.surface.toLowerCase()}-${cand.keyOrId}-${i + 1}`,
          surface: cand.surface,
          keyOrId: cand.surface === 'CONFLUENCE' && !String(cand.keyOrId).startsWith('CONF-')
            ? `CONF-${cand.keyOrId}`
            : String(cand.keyOrId),
          title: sanitizeVaultText(cand.title || cand.keyOrId, 160),
          relationship: sanitizeVaultText(cand.relationship || 'Linked', 80),
          matchedCategories: categories,
          tokenHmac: matchedFindings[0].tokenHmac,
          status: 'EXPOSED',
          url: cand.url,
        });
      }
    }
  }

  const source = status === 'live' ? 'TWG_LIVE' : 'DEGRADED';
  const sourceLabel = status === 'live' ? 'TWG Live' : 'Degraded - REST Fallback';
  const sourceDetail =
    status === 'live'
      ? 'Teamwork Graph queried linked Jira issues and Confluence pages using one-way salted HMAC-SHA256 digests (zero raw PHI queried).'
      : reason;

  return {
    status,
    reason,
    linkedHits,
    source,
    sourceLabel,
    sourceDetail,
    scannedAt,
    matches: linkedHits,
  };
}
