import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { invoke, view } from '@forge/bridge';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import SectionMessage, { SectionMessageAction } from '@atlaskit/section-message';
import { token } from '@atlaskit/tokens';
import type {
  ActorType,
  AuditLedgerEntry,
  AuditPacketExport,
  BreachClock,
  CompliancePolicy,
  ComplianceQueueState,
  CustomOrgPattern,
  FindingStatus,
  ForgeViewContext,
  FrameworkId,
  GateStatus,
  IssueComplianceState,
  McpPolicyMode,
  PolicySandboxResult,
  UnverifiedAttachment,
} from './types';
import { AttachmentRedactor } from './AttachmentRedactor';

export interface CordonMarkProps {
  size?: number;
  className?: string;
}

export function CordonMark({ size = 24, className }: CordonMarkProps): React.JSX.Element {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      className={className}
      role="img"
      aria-label="Cordon checkpoint mark"
    >
      <rect x="3" y="4" width="3.2" height="16" rx="0.6" fill="#172B4D" />
      <rect x="17.8" y="8.6" width="3.2" height="11.4" rx="0.6" fill="#172B4D" />
      <path d="M6 14.9L18 9.1V12.3L6 18.1V14.9Z" fill="#172B4D" />
      <rect x="17.8" y="4" width="3.2" height="3.2" rx="0.6" fill="#0C66E4" />
    </svg>
  );
}

export interface AppProps {
  overrideMode?: 'issue' | 'global';
  overrideIssueKey?: string;
  refreshNonce?: number;
  onSelectIssue?: (issueKey: string) => void;
  onStateChange?: () => void;
}

const ALL_FRAMEWORKS: Array<{ id: FrameworkId; title: string; description: string }> = [
  {
    id: 'HIPAA',
    title: 'HIPAA 18 Safe Harbor',
    description: 'SSN, MRN, MBI, DEA, clinical DOB, patient name, ICD-10',
  },
  {
    id: 'PCI',
    title: 'PCI-DSS Cardholder',
    description: 'Luhn-validated PANs and CVV context checks',
  },
  {
    id: 'ISO27001',
    title: 'ISO 27001 / SOC 2 Secrets',
    description: 'AWS keys, GitHub/Stripe tokens, PEM keys, JWTs, DB URIs',
  },
  {
    id: 'GDPR',
    title: 'GDPR Identifiers',
    description: 'ISO 13616 mod-97 validated IBANs',
  },
];

function formatTimestamp(iso: string): string {
  try {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return iso;
    }
    return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return iso;
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function shortHash(hash: string): string {
  if (!hash) {
    return '00000000';
  }
  if (hash.length <= 16) {
    return hash;
  }
  return `${hash.slice(0, 10)}...${hash.slice(-6)}`;
}

type LozengeAppearance = 'default' | 'inprogress' | 'moved' | 'removed' | 'success';
type SectionMessageAppearance = 'information' | 'warning' | 'error' | 'success';

function gateLozengeAppearance(status: GateStatus): LozengeAppearance {
  if (status === 'BLOCKED') {
    return 'removed';
  }
  if (status === 'WAIVED') {
    return 'moved';
  }
  return 'success';
}

function frameworkLozengeAppearance(framework: FrameworkId): LozengeAppearance {
  if (framework === 'HIPAA') {
    return 'removed';
  }
  if (framework === 'PCI') {
    return 'moved';
  }
  if (framework === 'ISO27001') {
    return 'inprogress';
  }
  return 'default';
}

function findingStatusAppearance(status: FindingStatus): LozengeAppearance {
  if (status === 'OPEN') {
    return 'removed';
  }
  if (status === 'WAIVED') {
    return 'moved';
  }
  return 'success';
}

function actorTypeAppearance(actorType: ActorType): LozengeAppearance {
  if (actorType === 'HUMAN') {
    return 'inprogress';
  }
  if (actorType === 'ROVO_MCP') {
    return 'moved';
  }
  return 'default';
}

function clockSeverityAppearance(clock: BreachClock): LozengeAppearance {
  if (clock.overdue || clock.severity === 'CRITICAL') {
    return 'removed';
  }
  if (clock.severity === 'WARNING') {
    return 'moved';
  }
  return 'inprogress';
}

function feedbackAppearance(tone: 'info' | 'success' | 'warning'): SectionMessageAppearance {
  if (tone === 'success') {
    return 'success';
  }
  if (tone === 'warning') {
    return 'warning';
  }
  return 'information';
}

function actorTypeLabel(actorType: ActorType): string {
  if (actorType === 'HUMAN') {
    return 'HUMAN';
  }
  if (actorType === 'ROVO_MCP') {
    return 'ROVO MCP';
  }
  return 'AUTOMATION';
}

function actionLabel(action: AuditLedgerEntry['action']): string {
  return action.replace(/_/g, ' ');
}

function triggerJsonDownload(filename: string, data: unknown): void {
  const content = JSON.stringify(data, null, 2);
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

interface AuditLedgerTableProps {
  entries: AuditLedgerEntry[];
  showIssueColumn: boolean;
  ledgerValid: boolean;
  filterActor?: 'ALL' | ActorType;
  onFilterActorChange?: (next: 'ALL' | ActorType) => void;
}

function AuditLedgerTable({
  entries,
  showIssueColumn,
  ledgerValid,
  filterActor,
  onFilterActorChange,
}: AuditLedgerTableProps): React.JSX.Element {
  const filteredEntries = useMemo(() => {
    if (!filterActor || filterActor === 'ALL') {
      return entries;
    }
    return entries.filter((entry) => entry.actorType === filterActor);
  }, [entries, filterActor]);

  return (
    <section className="cordon-section" aria-label="Audit log">
      <div className="cordon-section-bar">
        <div className="ads-card-title-row">
          <Lozenge appearance={ledgerValid ? 'success' : 'removed'} maxWidth={200}>
            {ledgerValid ? 'Chain verified' : 'Chain mismatch'}
          </Lozenge>
          <span className="ads-card-subtitle">{entries.length} entries</span>
        </div>
        {onFilterActorChange && filterActor ? (
          <div className="filter-bar">
            <select
              className="ads-select"
              aria-label="Filter ledger by actor type"
              value={filterActor}
              onChange={(event) => onFilterActorChange(event.target.value as 'ALL' | ActorType)}
            >
              <option value="ALL">All actors ({entries.length})</option>
              <option value="HUMAN">Human</option>
              <option value="AUTOMATION">Automation</option>
              <option value="ROVO_MCP">Rovo / MCP</option>
            </select>
          </div>
        ) : null}
      </div>

      {filteredEntries.length === 0 ? (
        <div className="cordon-empty">No audit entries match the current filter.</div>
      ) : (
        <div className="ads-table-wrap">
          <table className="ads-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Timestamp</th>
                {showIssueColumn ? <th>Issue</th> : null}
                <th>Action</th>
                <th>Actor</th>
                <th>Actor Type</th>
                <th>Summary</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {filteredEntries.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">#{entry.seq}</td>
                  <td className="mono">{formatTimestamp(entry.timestamp)}</td>
                  {showIssueColumn ? <td className="mono">{entry.issueKey}</td> : null}
                  <td>
                    <Lozenge appearance="default" maxWidth={240}>
                      {actionLabel(entry.action)}
                    </Lozenge>
                  </td>
                  <td>{entry.actorDisplay}</td>
                  <td>
                    <Lozenge appearance={actorTypeAppearance(entry.actorType)}>
                      {actorTypeLabel(entry.actorType)}
                    </Lozenge>
                  </td>
                  <td>{entry.summary}</td>
                  <td className="hash-cell" title={`Prev: ${entry.prevHash} | Entry: ${entry.entryHash}`}>
                    {shortHash(entry.entryHash)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

interface IssuePanelViewProps {
  issueKey: string;
  projectKey: string;
  refreshNonce?: number;
  onStateChange?: () => void;
}

function IssuePanelView({
  issueKey,
  projectKey,
  refreshNonce,
  onStateChange,
}: IssuePanelViewProps): React.JSX.Element {
  const [state, setState] = useState<IssueComplianceState | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'success' | 'warning'; text: string } | null>(null);
  const [waiverReason, setWaiverReason] = useState<string>('');
  const [ledgerActorFilter, setLedgerActorFilter] = useState<'ALL' | ActorType>('ALL');
  const [activeTab, setActiveTab] = useState<'findings' | 'safe-context' | 'spread' | 'waiver' | 'audit'>('findings');
  const [safeContextMode, setSafeContextMode] = useState<McpPolicyMode>('deidentify');
  const [copiedSafeJson, setCopiedSafeJson] = useState<boolean>(false);
  const [activeRedactorAttachment, setActiveRedactorAttachment] = useState<UnverifiedAttachment | null>(null);

  const loadIssue = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = (await invoke('getIssueState', {
        issueKey,
        projectKey,
      })) as IssueComplianceState;
      setState(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load compliance state.');
    } finally {
      setLoading(false);
    }
  }, [issueKey, projectKey]);

  useEffect(() => {
    setFeedback(null);
    setError(null);
    setWaiverReason('');
    setActiveRedactorAttachment(null);
    setCopiedSafeJson(false);
  }, [issueKey]);

  useEffect(() => {
    if (state?.policy?.mcpMode) {
      setSafeContextMode(state.policy.mcpMode);
    }
  }, [state?.policy?.mcpMode]);

  useEffect(() => {
    void loadIssue();
  }, [loadIssue, refreshNonce]);

  const handleRedactNow = async (): Promise<void> => {
    setBusyAction('redact');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('redactIssue', { issueKey })) as IssueComplianceState;
      setState(updated);
      setFeedback({
        tone: 'success',
        text: `Replaced open findings in ${issueKey} with Safe Harbor tokens and unblocked workflow transitions.`,
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Redaction failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleTraceSpread = async (): Promise<void> => {
    setBusyAction('spread');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('traceSpread', { issueKey })) as IssueComplianceState;
      setState(updated);
      const count = updated.spread.matches.length;
      setFeedback({
        tone: count > 0 ? 'warning' : 'info',
        text:
          count > 0
            ? `Spread scan finished (${updated.spread.sourceLabel}): matched ${count} linked surface(s) by salted HMAC digest.`
            : `Spread scan finished (${updated.spread.sourceLabel}): no matching token digests found on linked surfaces.`,
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cross-surface trace failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSeedDemo = async (): Promise<void> => {
    setBusyAction('seed');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('seedClinicalDemo', {
        issueKey,
        projectKey,
      })) as IssueComplianceState;
      setState(updated);
      setFeedback({
        tone: 'info',
        text: 'Seeded synthetic HIPAA/PCI clinical support leak, linked Confluence triage note, and clean engineering control ticket.',
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to seed clinical demo.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleEscalateBreach = async (): Promise<void> => {
    setBusyAction('escalate');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('escalateBreach', {
        issueKey,
        projectKey,
      })) as IssueComplianceState;
      setState(updated);
      setFeedback({
        tone: 'info',
        text: updated.escalationIssueKey
          ? `Opened zero-PHI breach triage task ${updated.escalationIssueKey} and logged escalation to the audit vault.`
          : 'Opened zero-PHI breach triage task.',
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to open breach triage task.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleWaiverSubmit = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const trimmed = waiverReason.trim();
    if (!trimmed) {
      setError('Enter a documented false-positive justification before recording a waiver.');
      return;
    }
    setBusyAction('waiver');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('requestWaiver', {
        issueKey,
        reason: trimmed,
      })) as IssueComplianceState;
      setState(updated);
      setWaiverReason('');
      setFeedback({
        tone: 'warning',
        text: `Recorded Separation-of-Duties waiver for ${issueKey} and appended entry to the immutable ledger.`,
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Waiver request was rejected.');
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !state) {
    return (
      <div className="cordon-app cordon-app--issue">
        <div className="cordon-loading">
          <CordonMark size={20} />
          <span>Scanning {issueKey} inside Atlassian Forge...</span>
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="cordon-app cordon-app--issue">
        <div className="cordon-body">
          <SectionMessage
            appearance="error"
            title="Compliance state unavailable"
            actions={[
              <SectionMessageAction key="retry" onClick={() => void loadIssue()}>
                Retry
              </SectionMessageAction>,
            ]}
          >
            <p>{error ?? 'Could not retrieve issue data.'}</p>
          </SectionMessage>
        </div>
      </div>
    );
  }

  const openFindings = state.findings.filter((item) => item.status === 'OPEN');
  const hasOpenFindings = openFindings.length > 0;

  return (
    <div className="cordon-app cordon-app--issue">
      <header className="cordon-header">
        <div className="cordon-header-left">
          <CordonMark size={20} />
          <div className="cordon-title-row">
            <h1 className="cordon-title">Cordon</h1>
            <span className="cordon-issue-key">{state.issueKey}</span>
            <Lozenge appearance={gateLozengeAppearance(state.gate.status)} isBold maxWidth={260}>
              {state.gate.badgeLabel}
            </Lozenge>
            <span className="cordon-inline-meta">
              {openFindings.length} open · {state.spread.matches.length} linked · MCP {state.policy.mcpMode === 'block' ? 'block' : 'de-identify'}
            </span>
          </div>
        </div>

        <div className="cordon-actions">
          <Button
            appearance="primary"
            spacing="compact"
            isLoading={busyAction === 'redact'}
            isDisabled={!hasOpenFindings || (busyAction !== null && busyAction !== 'redact')}
            onClick={() => void handleRedactNow()}
          >
            Redact
          </Button>
          {hasOpenFindings && !state.escalationIssueKey ? (
            <Button
              appearance="default"
              spacing="compact"
              isLoading={busyAction === 'escalate'}
              isDisabled={busyAction !== null && busyAction !== 'escalate'}
              onClick={() => void handleEscalateBreach()}
            >
              Escalate
            </Button>
          ) : null}
          {state.escalationIssueKey ? (
            <Lozenge appearance="inprogress" maxWidth={200}>
              {state.escalationIssueKey}
            </Lozenge>
          ) : null}
          <Button
            appearance="subtle"
            spacing="compact"
            isLoading={busyAction === 'spread'}
            isDisabled={busyAction !== null && busyAction !== 'spread'}
            onClick={() => {
              setActiveTab('spread');
              void handleTraceSpread();
            }}
          >
            Rescan
          </Button>
        </div>
      </header>

      <div className="cordon-tabs" role="tablist" aria-label="Compliance views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'findings'}
          className={activeTab === 'findings' ? 'cordon-tab cordon-tab--active' : 'cordon-tab'}
          onClick={() => setActiveTab('findings')}
        >
          Findings ({state.findings.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'safe-context'}
          className={activeTab === 'safe-context' ? 'cordon-tab cordon-tab--active' : 'cordon-tab'}
          onClick={() => setActiveTab('safe-context')}
        >
          Safe context
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'spread'}
          className={activeTab === 'spread' ? 'cordon-tab cordon-tab--active' : 'cordon-tab'}
          onClick={() => setActiveTab('spread')}
        >
          Spread ({state.spread.matches.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'waiver'}
          className={activeTab === 'waiver' ? 'cordon-tab cordon-tab--active' : 'cordon-tab'}
          onClick={() => setActiveTab('waiver')}
        >
          Waiver
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'audit'}
          className={activeTab === 'audit' ? 'cordon-tab cordon-tab--active' : 'cordon-tab'}
          onClick={() => setActiveTab('audit')}
        >
          Audit log ({state.auditEntries.length})
        </button>
      </div>

      <div className="cordon-body">
        {error ? (
          <div role="alert">
            <SectionMessage appearance="error" title="Action failed">
              <p>{error}</p>
            </SectionMessage>
          </div>
        ) : null}

        {feedback ? (
          <div role="status">
            <SectionMessage appearance={feedbackAppearance(feedback.tone)}>
              <p>{feedback.text}</p>
            </SectionMessage>
          </div>
        ) : null}

        {state.redactionNotice?.showHistoryPurgeNotice ? (
          <div role="status">
            <SectionMessage
              appearance="warning"
              title={`Redacted ${state.redactionNotice.redactedCount} item${
                state.redactionNotice.redactedCount === 1 ? '' : 's'
              } - check Jira history`}
            >
              <p>
                Current fields were replaced by {state.redactionNotice.actorDisplay} on{' '}
                <span className="mono">{formatTimestamp(state.redactionNotice.redactedAt)}</span>. Prior issue history
                revisions may still contain the original text; purge via your Atlassian org SOP if required.
              </p>
            </SectionMessage>
          </div>
        ) : null}

        {state.breachClocks && state.breachClocks.length > 0 ? (
          <section className="breach-clock-strip" aria-label="Regulatory breach notification clocks">
            <span className="breach-clock-heading">Notification clocks</span>
            <div className="breach-clock-row">
              {state.breachClocks.map((clock) => (
                <div
                  key={clock.id}
                  className="breach-clock-item"
                  title={
                    clock.escalationReason
                      ? `${clock.regulation} deadline ${formatTimestamp(clock.deadlineAt)} - ${clock.escalationReason}`
                      : `${clock.regulation} deadline ${formatTimestamp(clock.deadlineAt)}`
                  }
                >
                  <Lozenge appearance={clockSeverityAppearance(clock)} isBold={clock.escalated}>
                    {clock.remainingLabel}
                  </Lozenge>
                  <span className="breach-clock-reg">{clock.regulation}</span>
                  <span className="breach-clock-win">{clock.windowLabel}</span>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {activeTab === 'findings' && state.unverifiedAttachments.length > 0 ? (
          <div role="region" aria-label="Unverified attachments">
            <SectionMessage
              appearance="warning"
              title={`${state.unverifiedAttachments.length} attachment${
                state.unverifiedAttachments.length === 1 ? '' : 's'
              } not scanned`}
            >
              <p>
                Text rules do not inspect image pixels or scanned PDFs. Open the local browser canvas redactor to mask
                sensitive regions and export a clean PNG with zero external egress.
              </p>
              <div className="attachment-list">
                {state.unverifiedAttachments.map((att) => {
                  const isImage =
                    att.mimeType.startsWith('image/') ||
                    /\.(?:png|jpe?g|webp|gif|bmp)$/i.test(att.filename);
                  return (
                    <div key={att.id} className="attachment-item">
                      <div>
                        <span className="mono">{att.filename}</span>{' '}
                        <span className="ads-card-subtitle">({formatBytes(att.sizeBytes)})</span>
                      </div>
                      {isImage ? (
                        <Button
                          appearance="default"
                          spacing="compact"
                          onClick={() =>
                            setActiveRedactorAttachment((prev) =>
                              prev?.id === att.id ? null : att
                            )
                          }
                        >
                          {activeRedactorAttachment?.id === att.id
                            ? 'Hide local redactor'
                            : 'Open local canvas redactor'}
                        </Button>
                      ) : (
                        <Lozenge appearance="moved">Manual PDF check</Lozenge>
                      )}
                    </div>
                  );
                })}
              </div>
            </SectionMessage>
            {activeRedactorAttachment ? (
              <div style={{ marginTop: '10px' }}>
                <AttachmentRedactor
                  attachment={activeRedactorAttachment}
                  onClose={() => setActiveRedactorAttachment(null)}
                />
              </div>
            ) : null}
          </div>
        ) : null}

        {activeTab === 'findings' ? (
          <section className="cordon-section" aria-label="Detected compliance findings">
            {state.findings.length === 0 ? (
              <div className="cordon-empty">
                No HIPAA, PCI-DSS, ISO 27001, or GDPR findings on {state.issueKey}.
              </div>
            ) : (
              <div className="ads-table-wrap">
                <table className="ads-table">
                  <thead>
                    <tr>
                      <th>Framework</th>
                      <th>Type</th>
                      <th>Location</th>
                      <th>Masked value</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.findings.map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <Lozenge appearance={frameworkLozengeAppearance(finding.framework)}>
                            {finding.framework}
                          </Lozenge>
                        </td>
                        <td>
                          <div className="finding-label">{finding.label}</div>
                          <div className="finding-sub mono">{shortHash(finding.tokenHmac)}</div>
                        </td>
                        <td>{finding.location}</td>
                        <td className="mono">
                          {finding.status === 'REDACTED' && finding.redactedToken
                            ? finding.redactedToken
                            : finding.maskedPreview}
                        </td>
                        <td>
                          <Lozenge
                            appearance={findingStatusAppearance(finding.status)}
                            isBold={finding.status === 'OPEN'}
                          >
                            {finding.status}
                          </Lozenge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        ) : null}

        {activeTab === 'safe-context' ? (
          <section className="cordon-section safe-context-grid" aria-label="Safe context MCP preview">
            <div className="cordon-section-bar">
              <div className="ads-card-title-row">
                <strong className="ads-card-title">Safe Harbor Token Map &amp; Live MCP Envelope</strong>
                <Lozenge appearance={safeContextMode === 'block' ? 'removed' : 'inprogress'}>
                  {safeContextMode === 'block' ? 'STRICT BLOCK' : 'DE-IDENTIFY'}
                </Lozenge>
              </div>
              <div className="safe-mode-toggle" role="group" aria-label="MCP policy preview mode">
                <button
                  type="button"
                  className={
                    safeContextMode === 'deidentify'
                      ? 'safe-mode-btn safe-mode-btn--active'
                      : 'safe-mode-btn'
                  }
                  onClick={() => setSafeContextMode('deidentify')}
                >
                  De-identify
                </button>
                <button
                  type="button"
                  className={
                    safeContextMode === 'block'
                      ? 'safe-mode-btn safe-mode-btn--block'
                      : 'safe-mode-btn'
                  }
                  onClick={() => setSafeContextMode('block')}
                >
                  Strict Block
                </button>
              </div>
            </div>

            {state.safeContextPreview.substitutions.length === 0 ? (
              <div className="cordon-empty">
                No sensitive identifiers require substitution on {state.issueKey}.
              </div>
            ) : (
              <div className="ads-table-wrap">
                <table className="ads-table">
                  <thead>
                    <tr>
                      <th>Framework</th>
                      <th>Masked finding</th>
                      <th>Safe Harbor token</th>
                      <th>Location</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.safeContextPreview.substitutions.map((sub) => (
                      <tr key={sub.id}>
                        <td>
                          <Lozenge appearance={frameworkLozengeAppearance(sub.framework)}>
                            {sub.framework}
                          </Lozenge>
                        </td>
                        <td className="mono">{sub.maskedPreview}</td>
                        <td>
                          <span className="masked-chip">{sub.safeToken}</span>
                        </td>
                        <td>{sub.location}</td>
                        <td>
                          <Lozenge appearance={findingStatusAppearance(sub.status)}>
                            {sub.status}
                          </Lozenge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="safe-json-block">
              <div className="cordon-section-bar">
                <span className="policy-group-label">
                  Live <span className="mono">get-safe-context</span> response for Rovo / Claude Code
                </span>
                <Button
                  appearance="subtle"
                  spacing="compact"
                  onClick={() => {
                    const activeEnv =
                      safeContextMode === 'block'
                        ? state.safeContextPreview.blockEnvelope
                        : state.safeContextPreview.deidentifyEnvelope;
                    void navigator.clipboard?.writeText(JSON.stringify(activeEnv, null, 2)).then(() => {
                      setCopiedSafeJson(true);
                      window.setTimeout(() => setCopiedSafeJson(false), 1800);
                    });
                  }}
                >
                  {copiedSafeJson ? 'Copied' : 'Copy JSON'}
                </Button>
              </div>
              <pre className="safe-json-pre mono">
                {JSON.stringify(
                  safeContextMode === 'block'
                    ? state.safeContextPreview.blockEnvelope
                    : state.safeContextPreview.deidentifyEnvelope,
                  null,
                  2
                )}
              </pre>
            </div>
          </section>
        ) : null}

        {activeTab === 'spread' ? (
          <section className="cordon-section" aria-label="Cross-surface leak spread">
            <div className="cordon-section-bar">
              <Lozenge
                appearance={state.spread.source === 'TWG_LIVE' ? 'inprogress' : 'moved'}
                maxWidth={220}
              >
                {state.spread.source === 'TWG_LIVE' ? 'Teamwork Graph' : 'REST fallback'}
              </Lozenge>
              <span className="ads-card-subtitle mono">
                {formatTimestamp(state.spread.scannedAt)}
              </span>
            </div>
            {state.spread.matches.length === 0 ? (
              <div className="cordon-empty">
                No linked Jira issues or Confluence pages match findings from {state.issueKey}.
              </div>
            ) : (
              <div className="ads-table-wrap">
                <table className="ads-table">
                  <thead>
                    <tr>
                      <th>Surface</th>
                      <th>Item</th>
                      <th>Matched</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.spread.matches.map((match) => (
                      <tr key={match.id}>
                        <td>
                          <Lozenge appearance="default">{match.surface}</Lozenge>
                        </td>
                        <td>
                          <div className="finding-label">
                            <span className="mono">{match.keyOrId}</span> {match.title}
                          </div>
                          <div className="finding-sub">{match.relationship}</div>
                        </td>
                        <td className="mono">{match.matchedCategories.join(', ')}</td>
                        <td>
                          <Lozenge
                            appearance={match.status === 'EXPOSED' ? 'removed' : 'success'}
                            isBold={match.status === 'EXPOSED'}
                          >
                            {match.status}
                          </Lozenge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        ) : null}

        {activeTab === 'waiver' ? (
          <section className="cordon-section waiver-grid" aria-label="False-positive waiver">
            <div className="cordon-section-bar">
              <span className="ads-card-subtitle">
                Author: <strong>{state.waiver.authorDisplay}</strong> · Reviewer:{' '}
                <strong>{state.waiver.currentUserDisplay}</strong>
              </span>
              <Lozenge
                appearance={
                  state.waiver.activeWaiver
                    ? 'moved'
                    : state.waiver.currentUserIsAuthor
                      ? 'removed'
                      : 'default'
                }
                maxWidth={220}
              >
                {state.waiver.activeWaiver
                  ? 'Waiver active'
                  : state.waiver.currentUserIsAuthor
                    ? 'Self-waiver blocked'
                    : 'Eligible'}
              </Lozenge>
            </div>

            {state.waiver.activeWaiver ? (
              <SectionMessage
                appearance="warning"
                title={`Approved by ${state.waiver.activeWaiver.approvedByDisplay} on ${formatTimestamp(
                  state.waiver.activeWaiver.approvedAt
                )}`}
              >
                <p>{state.waiver.activeWaiver.reason}</p>
              </SectionMessage>
            ) : state.waiver.currentUserIsAuthor ? (
              <SectionMessage appearance="information" title="Separation of duties">
                <p>{state.waiver.sodNotice}</p>
              </SectionMessage>
            ) : hasOpenFindings ? (
              <form className="waiver-form" onSubmit={(event) => void handleWaiverSubmit(event)}>
                <label className="policy-group-label" htmlFor="cordon-waiver-reason">
                  Justification
                </label>
                <textarea
                  id="cordon-waiver-reason"
                  className="ads-textarea"
                  placeholder="Document why these matches are synthetic or false positives."
                  value={waiverReason}
                  onChange={(event) => setWaiverReason(event.target.value)}
                  disabled={busyAction !== null}
                />
                <div className="cordon-actions">
                  <Button
                    type="submit"
                    appearance="default"
                    spacing="compact"
                    isLoading={busyAction === 'waiver'}
                    isDisabled={waiverReason.trim().length < 8 || (busyAction !== null && busyAction !== 'waiver')}
                  >
                    Approve waiver
                  </Button>
                </div>
              </form>
            ) : (
              <div className="cordon-empty">No open findings require an exception.</div>
            )}
          </section>
        ) : null}

        {activeTab === 'audit' ? (
          <AuditLedgerTable
            entries={state.auditEntries}
            showIssueColumn={false}
            ledgerValid={state.ledgerValid}
            filterActor={ledgerActorFilter}
            onFilterActorChange={setLedgerActorFilter}
          />
        ) : null}

        <div className="cordon-footer-row">
          <span className="cordon-footer-note">
            Scanned <span className="mono">{formatTimestamp(state.lastScannedAt)}</span>
          </span>
          <button
            type="button"
            className="cordon-text-link"
            disabled={busyAction !== null}
            onClick={() => void handleSeedDemo()}
          >
            {busyAction === 'seed' ? 'Seeding...' : 'Load sample issue'}
          </button>
        </div>
      </div>
    </div>
  );
}

interface GlobalPageViewProps {
  refreshNonce?: number;
  onSelectIssue?: (issueKey: string) => void;
  onStateChange?: () => void;
}

function GlobalPageView({
  refreshNonce,
  onSelectIssue,
  onStateChange,
}: GlobalPageViewProps): React.JSX.Element {
  const [queue, setQueue] = useState<ComplianceQueueState | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'success'; text: string } | null>(null);

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | GateStatus>('ALL');
  const [frameworkFilter, setFrameworkFilter] = useState<'ALL' | FrameworkId>('ALL');
  const [ledgerActorFilter, setLedgerActorFilter] = useState<'ALL' | ActorType>('ALL');
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const [draftFrameworks, setDraftFrameworks] = useState<FrameworkId[]>(['HIPAA', 'PCI', 'ISO27001', 'GDPR']);
  const [draftMcpMode, setDraftMcpMode] = useState<McpPolicyMode>('deidentify');
  const [draftStrictGate, setDraftStrictGate] = useState<boolean>(true);

  const [newRuleName, setNewRuleName] = useState<string>('');
  const [newRuleFramework, setNewRuleFramework] = useState<FrameworkId>('HIPAA');
  const [newRuleRegex, setNewRuleRegex] = useState<string>('');
  const [newRuleToken, setNewRuleToken] = useState<string>('');

  const [sandboxText, setSandboxText] = useState<string>(
    'Patient: Jane Doe (MRN-884120, SSN 078-05-1120) enrolled in study TRIAL-482910. Co-pay card 4532-0151-1283-0366.'
  );
  const [sandboxResult, setSandboxResult] = useState<PolicySandboxResult | null>(null);

  const syncPolicyDraft = (policy: CompliancePolicy): void => {
    setDraftFrameworks(policy.enabledFrameworks);
    setDraftMcpMode(policy.mcpMode);
    setDraftStrictGate(policy.strictWorkflowGate);
  };

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = (await invoke('getComplianceQueue', {})) as ComplianceQueueState;
      setQueue(result);
      syncPolicyDraft(result.policy);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load compliance queue.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue, refreshNonce]);

  const filteredIssues = useMemo(() => {
    if (!queue) {
      return [];
    }
    const query = searchQuery.trim().toLowerCase();
    return queue.issues.filter((row) => {
      if (statusFilter !== 'ALL' && row.gateStatus !== statusFilter) {
        return false;
      }
      if (frameworkFilter !== 'ALL' && !row.frameworks.includes(frameworkFilter)) {
        return false;
      }
      if (query) {
        const hay = `${row.issueKey} ${row.projectKey} ${row.summary}`.toLowerCase();
        if (!hay.includes(query)) {
          return false;
        }
      }
      return true;
    });
  }, [queue, searchQuery, statusFilter, frameworkFilter]);

  const toggleFramework = (framework: FrameworkId): void => {
    setDraftFrameworks((prev) => {
      if (prev.includes(framework)) {
        return prev.length > 1 ? prev.filter((item) => item !== framework) : prev;
      }
      return [...prev, framework];
    });
  };

  const handleSavePolicy = async (): Promise<void> => {
    setBusyAction('policy');
    setError(null);
    setFeedback(null);
    try {
      const updated = (await invoke('updatePolicy', {
        enabledFrameworks: draftFrameworks,
        mcpMode: draftMcpMode,
        strictWorkflowGate: draftStrictGate,
      })) as ComplianceQueueState;
      setQueue(updated);
      syncPolicyDraft(updated.policy);
      setFeedback({
        tone: 'success',
        text: `Saved policy (MCP mode: ${updated.policy.mcpMode === 'block' ? 'Block' : 'De-identify'}) and recorded immutable POLICY_CHANGED ledger entry.`,
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save compliance policy.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportAuditPacket = async (): Promise<void> => {
    setBusyAction('export');
    setError(null);
    setFeedback(null);
    try {
      const packet = (await invoke('exportAuditPacket', {})) as AuditPacketExport;
      const dateStamp = packet.exportedAt.slice(0, 10);
      triggerJsonDownload(`cordon-audit-packet-${dateStamp}.json`, packet);
      setFeedback({
        tone: 'info',
        text: `Downloaded cordon-audit-packet-${dateStamp}.json (${packet.ledgerIntegrity.entryCount} hash-chained rows, zero raw PHI).`,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Audit packet export failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleCopyCli = async (): Promise<void> => {
    if (!queue) {
      return;
    }
    try {
      await navigator.clipboard.writeText(queue.verifierCliCommand);
      setCopiedCli(true);
      window.setTimeout(() => setCopiedCli(false), 1800);
    } catch {
      setCopiedCli(false);
    }
  };

  const handleAddCustomPattern = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!queue) {
      return;
    }
    const name = newRuleName.trim();
    const regex = newRuleRegex.trim();
    if (name.length < 2 || regex.length < 2) {
      setError('Enter a pattern name and a regular expression.');
      return;
    }
    setBusyAction('patterns');
    setError(null);
    setFeedback(null);
    try {
      const nextPatterns: CustomOrgPattern[] = [
        ...(queue.customPatterns || []),
        {
          id: `cust-${Date.now()}`,
          name,
          framework: newRuleFramework,
          regex,
          token: newRuleToken.trim() || `[${name.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_REDACTED]`,
          enabled: true,
          createdAt: new Date().toISOString(),
          createdBy: queue.policy.updatedBy,
        },
      ];
      const updated = (await invoke('saveCustomPatterns', {
        patterns: nextPatterns,
      })) as ComplianceQueueState;
      setQueue(updated);
      setNewRuleName('');
      setNewRuleRegex('');
      setNewRuleToken('');
      setFeedback({
        tone: 'success',
        text: `Saved custom pattern "${name}" and logged POLICY_CHANGED to the audit ledger.`,
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save custom pattern.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteCustomPattern = async (patternId: string): Promise<void> => {
    if (!queue) {
      return;
    }
    setBusyAction('patterns');
    setError(null);
    setFeedback(null);
    try {
      const nextPatterns = (queue.customPatterns || []).filter((p) => p.id !== patternId);
      const updated = (await invoke('saveCustomPatterns', {
        patterns: nextPatterns,
      })) as ComplianceQueueState;
      setQueue(updated);
      setFeedback({
        tone: 'info',
        text: 'Removed custom organization pattern and updated the audit ledger.',
      });
      onStateChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to remove custom pattern.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunSandbox = async (): Promise<void> => {
    if (!queue) {
      return;
    }
    setBusyAction('sandbox');
    setError(null);
    try {
      const res = (await invoke('testPolicySandbox', {
        text: sandboxText,
        enabledFrameworks: draftFrameworks,
        customPatterns: queue.customPatterns || [],
      })) as PolicySandboxResult;
      setSandboxResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Policy sandbox scan failed.');
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !queue) {
    return (
      <div className="cordon-app cordon-app--global">
        <div className="cordon-loading">
          <CordonMark size={24} />
          <span>Loading Cordon Compliance Queue...</span>
        </div>
      </div>
    );
  }

  if (!queue) {
    return (
      <div className="cordon-app cordon-app--global">
        <SectionMessage
          appearance="error"
          title="Compliance Queue unavailable"
          actions={[
            <SectionMessageAction key="retry" onClick={() => void loadQueue()}>
              Retry
            </SectionMessageAction>,
          ]}
        >
          <p>{error ?? 'Could not load queue data.'}</p>
        </SectionMessage>
      </div>
    );
  }

  return (
    <div className="cordon-app cordon-app--global">
      <header className="cordon-header">
        <div className="cordon-header-left">
          <CordonMark size={28} />
          <div className="cordon-title-group">
            <div className="cordon-title-row">
              <h1 className="cordon-title">Cordon Compliance Queue</h1>
              <Lozenge appearance="default">RUNS ON ATLASSIAN</Lozenge>
              <Lozenge appearance={queue.policy.mcpMode === 'block' ? 'removed' : 'inprogress'}>
                {`MCP: ${queue.policy.mcpMode === 'block' ? 'BLOCK' : 'DE-IDENTIFY'}`}
              </Lozenge>
            </div>
            <p className="cordon-subtitle">
              Cross-project HIPAA, PCI-DSS, ISO 27001, and GDPR enforcement with zero-egress scanning and permanent
              hash-chained audit logs.
            </p>
          </div>
        </div>

        <div className="cordon-actions">
          <Button
            appearance="default"
            isDisabled={busyAction !== null}
            onClick={() => void loadQueue()}
          >
            Refresh
          </Button>
          <Button
            appearance="primary"
            isLoading={busyAction === 'export'}
            isDisabled={busyAction !== null && busyAction !== 'export'}
            onClick={() => void handleExportAuditPacket()}
          >
            Export JSON Audit Packet
          </Button>
        </div>
      </header>

      <div className="cordon-body">
        {error ? (
          <div role="alert">
            <SectionMessage appearance="error" title="Operation error">
              <p>{error}</p>
            </SectionMessage>
          </div>
        ) : null}

        {feedback ? (
          <div role="status">
            <SectionMessage appearance={feedbackAppearance(feedback.tone)}>
              <p>{feedback.text}</p>
            </SectionMessage>
          </div>
        ) : null}

        {/* 4-column hairline metric strip */}
        <section className="metric-strip" aria-label="Compliance summary metrics">
          <div className="metric-cell">
            <span className="metric-label">Non-compliant issues</span>
            <div className="metric-value-row">
              <span className="metric-value">{queue.metrics.nonCompliantIssues}</span>
              <Lozenge
                appearance={queue.metrics.nonCompliantIssues > 0 ? 'removed' : 'success'}
                isBold
              >
                {queue.metrics.nonCompliantIssues > 0 ? 'ACTION NEEDED' : 'ALL CLEAN'}
              </Lozenge>
            </div>
            <span className="metric-footnote tabular">
              {queue.metrics.totalScannedIssues} scanned across regulated projects
            </span>
          </div>

          <div className="metric-cell">
            <span className="metric-label">Redacted</span>
            <div className="metric-value-row">
              <span className="metric-value">{queue.metrics.redactedFindings}</span>
              <Lozenge appearance="success">SAFE HARBOR</Lozenge>
            </div>
            <span className="metric-footnote tabular">
              {queue.metrics.redactedIssues} issue(s) cleared via 1-click redaction
            </span>
          </div>

          <div className="metric-cell">
            <span className="metric-label">Human vs Bot actions</span>
            <div className="metric-value-row">
              <span className="metric-value">
                {queue.metrics.humanActions} / {queue.metrics.botActions}
              </span>
            </div>
            <span className="metric-footnote tabular">
              {queue.metrics.automationActions} Automation, {queue.metrics.rovoMcpActions} Rovo MCP
            </span>
          </div>

          <div className="metric-cell">
            <span className="metric-label">Ledger integrity</span>
            <div className="metric-value-row">
              <Lozenge appearance={queue.metrics.ledgerValid ? 'success' : 'removed'} isBold>
                {queue.metrics.ledgerValid ? 'VERIFIED' : 'TAMPERED'}
              </Lozenge>
              <span
                className="mono"
                style={{ fontSize: '13px', fontWeight: 600, color: token('color.text', '#172B4D') }}
              >
                {queue.metrics.ledgerEntryCount} rows
              </span>
            </div>
            <span className="metric-footnote mono" title={queue.metrics.ledgerTipHash}>
              Tip {shortHash(queue.metrics.ledgerTipHash)}
            </span>
          </div>
        </section>

        {/* Cross-project queue table */}
        <section className="ads-card" aria-label="Cross-project compliance queue">
          <div className="ads-card-header">
            <div className="ads-card-title-row">
              <h2 className="ads-card-title">Cross-Project Compliance Queue</h2>
              <span className="ads-card-subtitle tabular">
                Showing {filteredIssues.length} of {queue.issues.length} monitored issues
              </span>
            </div>
            <div className="filter-bar">
              <input
                type="search"
                className="ads-input"
                placeholder="Filter by key, project, or summary"
                aria-label="Filter issues"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
              />
              <select
                className="ads-select"
                aria-label="Filter by gate status"
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value as 'ALL' | GateStatus)}
              >
                <option value="ALL">All gates</option>
                <option value="BLOCKED">Blocked</option>
                <option value="CLEAN">Clean</option>
                <option value="WAIVED">Waived</option>
              </select>
              <select
                className="ads-select"
                aria-label="Filter by framework"
                value={frameworkFilter}
                onChange={(event) => setFrameworkFilter(event.target.value as 'ALL' | FrameworkId)}
              >
                <option value="ALL">All frameworks</option>
                <option value="HIPAA">HIPAA</option>
                <option value="PCI">PCI-DSS</option>
                <option value="ISO27001">ISO 27001</option>
                <option value="GDPR">GDPR</option>
              </select>
            </div>
          </div>

          {filteredIssues.length === 0 ? (
            <div className="cordon-empty">No issues match the selected filters.</div>
          ) : (
            <div className="ads-table-wrap">
              <table className="ads-table">
                <thead>
                  <tr>
                    <th>Issue</th>
                    <th>Project</th>
                    <th>Gate</th>
                    <th>Frameworks</th>
                    <th>Findings</th>
                    <th>Breach clock</th>
                    <th>Spread</th>
                    <th>Last Scanned</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredIssues.map((row) => (
                    <tr key={row.issueKey}>
                      <td>
                        <div>
                          {onSelectIssue ? (
                            <button
                              type="button"
                              className="queue-issue-link"
                              onClick={() => onSelectIssue(row.issueKey)}
                            >
                              {row.issueKey}
                            </button>
                          ) : (
                            <span className="mono" style={{ fontWeight: 600 }}>
                              {row.issueKey}
                            </span>
                          )}
                        </div>
                        <div className="finding-sub">{row.summary}</div>
                      </td>
                      <td className="mono">{row.projectKey}</td>
                      <td>
                        <Lozenge appearance={gateLozengeAppearance(row.gateStatus)} isBold maxWidth={260}>
                          {row.badgeLabel}
                        </Lozenge>
                      </td>
                      <td>
                        <div className="cordon-meta-chips">
                          {row.frameworks.length === 0 ? (
                            <Lozenge appearance="default">NONE</Lozenge>
                          ) : (
                            row.frameworks.map((fw) => (
                              <Lozenge key={fw} appearance={frameworkLozengeAppearance(fw)}>
                                {fw}
                              </Lozenge>
                            ))
                          )}
                        </div>
                      </td>
                      <td className="mono">
                        {row.openFindings} open / {row.redactedFindings} redacted
                      </td>
                      <td>
                        {row.breachClocks && row.breachClocks.length > 0 ? (
                          <div className="cordon-meta-chips">
                            <Lozenge
                              appearance={clockSeverityAppearance(row.breachClocks[0])}
                              isBold={row.breachClocks[0].escalated}
                              maxWidth={200}
                            >
                              {`${row.breachClocks[0].framework} ${row.breachClocks[0].remainingLabel}`}
                            </Lozenge>
                          </div>
                        ) : (
                          <span className="finding-sub">None</span>
                        )}
                      </td>
                      <td className="mono">
                        {row.spreadMatches > 0 ? (
                          <Lozenge appearance="moved">{`${row.spreadMatches} linked`}</Lozenge>
                        ) : (
                          '0'
                        )}
                      </td>
                      <td className="mono">{formatTimestamp(row.lastScannedAt)}</td>
                      <td>
                        {onSelectIssue ? (
                          <Button
                            appearance="default"
                            spacing="compact"
                            onClick={() => onSelectIssue(row.issueKey)}
                          >
                            Inspect
                          </Button>
                        ) : (
                          <span className="finding-sub">Open in Jira</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Policy controls + Audit Packet export */}
        <div className="global-two-col">
          <section className="ads-card" aria-label="Framework and MCP policy controls">
            <div className="ads-card-header">
              <div className="ads-card-title-row">
                <h2 className="ads-card-title">Framework &amp; Safe-Context MCP Policy</h2>
              </div>
              <span className="ads-card-subtitle">
                Updated by {queue.policy.updatedBy}
              </span>
            </div>

            <div className="ads-card-body policy-section">
              <div className="policy-group">
                <span className="policy-group-label">Enabled deterministic detectors</span>
                <div className="policy-check-grid">
                  {ALL_FRAMEWORKS.map((fw) => {
                    const checked = draftFrameworks.includes(fw.id);
                    return (
                      <label key={fw.id} className="policy-check-item">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleFramework(fw.id)}
                        />
                        <div>
                          <div className="policy-check-title">{fw.title}</div>
                          <div className="policy-check-desc">{fw.description}</div>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="policy-group">
                <span className="policy-group-label">
                  cordon-mcp firewall behavior for Rovo &amp; external coding agents
                </span>
                <div className="policy-radio-row">
                  <label
                    className={
                      draftMcpMode === 'deidentify'
                        ? 'policy-radio-card policy-radio-card--active'
                        : 'policy-radio-card'
                    }
                  >
                    <input
                      type="radio"
                      name="mcpMode"
                      value="deidentify"
                      checked={draftMcpMode === 'deidentify'}
                      onChange={() => setDraftMcpMode('deidentify')}
                    />
                    <div>
                      <div className="policy-check-title">De-identify (Safe Harbor)</div>
                      <div className="policy-check-desc">
                        Replace identifiers with [PATIENT_1] and [MRN_1] tokens so AI remains usable safely.
                      </div>
                    </div>
                  </label>

                  <label
                    className={
                      draftMcpMode === 'block'
                        ? 'policy-radio-card policy-radio-card--active'
                        : 'policy-radio-card'
                    }
                  >
                    <input
                      type="radio"
                      name="mcpMode"
                      value="block"
                      checked={draftMcpMode === 'block'}
                      onChange={() => setDraftMcpMode('block')}
                    />
                    <div>
                      <div className="policy-check-title">Block unredacted access</div>
                      <div className="policy-check-desc">
                        Hard-block AI context with BLOCKED_UNREDACTED_PHI until findings are redacted.
                      </div>
                    </div>
                  </label>
                </div>
              </div>

              <label className="policy-check-item">
                <input
                  type="checkbox"
                  checked={draftStrictGate}
                  onChange={(event) => setDraftStrictGate(event.target.checked)}
                />
                <div>
                  <div className="policy-check-title">Enforce fail-closed workflow validator</div>
                  <div className="policy-check-desc">
                    Block transitions (Triage to In Progress, Review to Done) whenever open findings exist.
                  </div>
                </div>
              </label>

              <div
                className="cordon-actions"
                style={{
                  justifyContent: 'space-between',
                  backgroundColor: token('color.background.neutral.subtle', 'transparent'),
                }}
              >
                <span className="cordon-subtitle">
                  Policy edits write an immutable POLICY_CHANGED row to the audit ledger.
                </span>
                <Button
                  appearance="primary"
                  isLoading={busyAction === 'policy'}
                  isDisabled={busyAction !== null && busyAction !== 'policy'}
                  onClick={() => void handleSavePolicy()}
                >
                  Save policy
                </Button>
              </div>
            </div>
          </section>

          <section className="ads-card" aria-label="External auditor export and verification">
            <div className="ads-card-header">
              <div className="ads-card-title-row">
                <h2 className="ads-card-title">Auditor Export &amp; Offline Verification</h2>
                <Lozenge appearance="success" isBold>
                  ZERO RAW PHI
                </Lozenge>
              </div>
            </div>

            <div className="ads-card-body policy-section">
              <p className="cordon-card-copy">
                Export a self-contained JSON audit packet for HIPAA, ISO 27001, SOC 2, and PCI-DSS reviewers. Every row
                includes actor attribution (Human, Automation, or Rovo MCP) and links to the previous entry via SHA-256.
              </p>

              <div className="cordon-actions">
                <Button
                  appearance="primary"
                  isLoading={busyAction === 'export'}
                  isDisabled={busyAction !== null && busyAction !== 'export'}
                  onClick={() => void handleExportAuditPacket()}
                >
                  Download JSON Audit Packet
                </Button>
              </div>

              <div className="policy-group">
                <span className="policy-group-label">Offline SHA-256 verifier CLI command</span>
                <div className="cli-box">
                  <code className="cli-code">{queue.verifierCliCommand}</code>
                  <Button
                    appearance="subtle"
                    spacing="compact"
                    onClick={() => void handleCopyCli()}
                  >
                    {copiedCli ? 'Copied' : 'Copy'}
                  </Button>
                </div>
                <span className="cordon-subtitle">
                  Recomputes every hash link offline and asserts that zero raw SSN, MRN, or PAN patterns exist in the
                  exported ledger.
                </span>
              </div>
            </div>
          </section>
        </div>

        {/* Custom Org Pattern Studio + Live Policy Sandbox */}
        <div className="global-two-col">
          <section className="ads-card" aria-label="Custom organization pattern studio">
            <div className="ads-card-header">
              <div className="ads-card-title-row">
                <h2 className="ads-card-title">Custom Org Pattern Studio</h2>
                <span className="ads-card-subtitle">
                  {(queue.customPatterns || []).length} active rule(s)
                </span>
              </div>
            </div>
            <div className="ads-card-body policy-section">
              {(queue.customPatterns || []).length === 0 ? (
                <div className="cordon-empty">No custom org patterns configured yet.</div>
              ) : (
                <div className="ads-table-wrap">
                  <table className="ads-table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Framework</th>
                        <th>Regex</th>
                        <th>Token</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(queue.customPatterns || []).map((pat) => (
                        <tr key={pat.id}>
                          <td className="finding-label">{pat.name}</td>
                          <td>
                            <Lozenge appearance={frameworkLozengeAppearance(pat.framework)}>
                              {pat.framework}
                            </Lozenge>
                          </td>
                          <td className="mono">{pat.regex}</td>
                          <td className="mono">{pat.token}</td>
                          <td>
                            <Button
                              appearance="subtle"
                              spacing="compact"
                              isDisabled={busyAction !== null}
                              onClick={() => void handleDeleteCustomPattern(pat.id)}
                            >
                              Remove
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <form className="pattern-form" onSubmit={(e) => void handleAddCustomPattern(e)}>
                <div className="pattern-form-row">
                  <input
                    type="text"
                    className="ads-input"
                    placeholder="Rule name (e.g. Clinical Trial ID)"
                    aria-label="Custom pattern name"
                    value={newRuleName}
                    onChange={(e) => setNewRuleName(e.target.value)}
                  />
                  <select
                    className="ads-select"
                    aria-label="Custom pattern framework"
                    value={newRuleFramework}
                    onChange={(e) => setNewRuleFramework(e.target.value as FrameworkId)}
                  >
                    <option value="HIPAA">HIPAA</option>
                    <option value="PCI">PCI-DSS</option>
                    <option value="ISO27001">ISO 27001</option>
                    <option value="GDPR">GDPR</option>
                  </select>
                </div>
                <div className="pattern-form-row">
                  <input
                    type="text"
                    className="ads-input mono"
                    placeholder="Regex (e.g. TRIAL-\d{6})"
                    aria-label="Custom pattern regex"
                    value={newRuleRegex}
                    onChange={(e) => setNewRuleRegex(e.target.value)}
                  />
                  <input
                    type="text"
                    className="ads-input mono"
                    placeholder="Token (e.g. [TRIAL_ID_REDACTED])"
                    aria-label="Custom pattern token"
                    value={newRuleToken}
                    onChange={(e) => setNewRuleToken(e.target.value)}
                  />
                </div>
                <div className="cordon-actions">
                  <Button
                    type="submit"
                    appearance="default"
                    spacing="compact"
                    isLoading={busyAction === 'patterns'}
                    isDisabled={busyAction !== null && busyAction !== 'patterns'}
                  >
                    Add org pattern
                  </Button>
                </div>
              </form>
            </div>
          </section>

          <section className="ads-card" aria-label="Live policy sandbox">
            <div className="ads-card-header">
              <div className="ads-card-title-row">
                <h2 className="ads-card-title">Live Policy Sandbox</h2>
                <Lozenge appearance="success">ZERO PERSISTENCE</Lozenge>
              </div>
              <button
                type="button"
                className="cordon-text-link"
                onClick={() =>
                  setSandboxText(
                    'Patient: Jane Doe (MRN-884120, SSN 078-05-1120) enrolled in study TRIAL-482910. Co-pay card 4532-0151-1283-0366.'
                  )
                }
              >
                Load sample snippet
              </button>
            </div>
            <div className="ads-card-body policy-section">
              <textarea
                className="ads-textarea mono"
                aria-label="Test snippet for policy sandbox"
                placeholder="Paste any clinical, payment, or secret snippet to test detection and Safe Harbor output without saving..."
                value={sandboxText}
                onChange={(e) => setSandboxText(e.target.value)}
              />
              <div className="cordon-actions">
                <Button
                  appearance="primary"
                  spacing="compact"
                  isLoading={busyAction === 'sandbox'}
                  isDisabled={!sandboxText.trim() || (busyAction !== null && busyAction !== 'sandbox')}
                  onClick={() => void handleRunSandbox()}
                >
                  Run sandbox scan
                </Button>
                {sandboxResult ? (
                  <span className="ads-card-subtitle mono">
                    {sandboxResult.findings.length} match(es) in {sandboxResult.durationMs} ms · persisted: false
                  </span>
                ) : null}
              </div>

              {sandboxResult ? (
                <div className="sandbox-result-box">
                  <div className="cordon-meta-chips">
                    {sandboxResult.findings.length === 0 ? (
                      <Lozenge appearance="success">CLEAN</Lozenge>
                    ) : (
                      sandboxResult.findings.map((f) => (
                        <Lozenge key={f.id} appearance={frameworkLozengeAppearance(f.framework)}>
                          {`${f.framework}: ${f.label}`}
                        </Lozenge>
                      ))
                    )}
                  </div>
                  <div className="policy-group">
                    <span className="policy-group-label">Safe Harbor de-identified output</span>
                    <pre className="safe-json-pre mono">{sandboxResult.deidentifiedText}</pre>
                  </div>
                </div>
              ) : null}
            </div>
          </section>
        </div>

        {/* Full permanent ledger */}
        <AuditLedgerTable
          entries={queue.auditEntries}
          showIssueColumn={true}
          ledgerValid={queue.metrics.ledgerValid}
          filterActor={ledgerActorFilter}
          onFilterActorChange={setLedgerActorFilter}
        />
      </div>
    </div>
  );
}

export default function App({
  overrideMode,
  overrideIssueKey,
  refreshNonce,
  onSelectIssue,
  onStateChange,
}: AppProps): React.JSX.Element {
  const [resolvedMode, setResolvedMode] = useState<'issue' | 'global' | null>(overrideMode ?? null);
  const [resolvedIssueKey, setResolvedIssueKey] = useState<string>(overrideIssueKey ?? '');
  const [resolvedProjectKey, setResolvedProjectKey] = useState<string>('CLIN');
  const [contextError, setContextError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function detectContext(): Promise<void> {
      try {
        const ctx = (await view.getContext()) as unknown as ForgeViewContext;
        if (!active) {
          return;
        }
        const moduleKey = (ctx?.moduleKey ?? '').toLowerCase();
        const extensionType = (ctx?.extension?.type ?? '').toLowerCase();
        const ctxIssueKey = ctx?.extension?.issue?.key ?? '';
        const ctxProjectKey = ctx?.extension?.project?.key ?? (ctxIssueKey ? ctxIssueKey.split('-')[0] : 'CLIN');

        const issueKey = overrideIssueKey || ctxIssueKey;
        const derivedProjectKey = issueKey ? issueKey.split('-')[0] : ctxProjectKey;

        if (overrideMode) {
          setResolvedMode(overrideMode);
        } else if (
          extensionType === 'jira:globalpage' ||
          moduleKey.includes('global') ||
          moduleKey.includes('queue') ||
          !issueKey
        ) {
          setResolvedMode('global');
        } else {
          setResolvedMode('issue');
        }

        setResolvedIssueKey(issueKey || 'CLIN-142');
        setResolvedProjectKey(derivedProjectKey || 'CLIN');
      } catch (err) {
        if (!active) {
          return;
        }
        setContextError(err instanceof Error ? err.message : 'Unable to read Forge context.');
        setResolvedMode(overrideMode ?? 'global');
      }
    }

    void detectContext();
    return () => {
      active = false;
    };
  }, [overrideMode, overrideIssueKey]);

  if (!resolvedMode) {
    return (
      <div className="cordon-app cordon-app--issue">
        <div className="cordon-loading">
          <CordonMark size={20} />
          <span>Initializing Cordon context...</span>
        </div>
      </div>
    );
  }

  if (contextError && !overrideMode) {
    return (
      <div className="cordon-app cordon-app--global">
        <div style={{ marginBottom: token('space.150', '12px') }}>
          <SectionMessage appearance="warning" title="Fallback context active">
            <p>{contextError}</p>
          </SectionMessage>
        </div>
        <GlobalPageView
          refreshNonce={refreshNonce}
          onSelectIssue={onSelectIssue}
          onStateChange={onStateChange}
        />
      </div>
    );
  }

  if (resolvedMode === 'issue') {
    return (
      <IssuePanelView
        issueKey={resolvedIssueKey}
        projectKey={resolvedProjectKey}
        refreshNonce={refreshNonce}
        onStateChange={onStateChange}
      />
    );
  }

  return (
    <GlobalPageView
      refreshNonce={refreshNonce}
      onSelectIssue={onSelectIssue}
      onStateChange={onStateChange}
    />
  );
}
