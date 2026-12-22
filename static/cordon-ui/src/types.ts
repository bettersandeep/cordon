export type FrameworkId = 'HIPAA' | 'PCI' | 'ISO27001' | 'GDPR';

export type FindingStatus = 'OPEN' | 'REDACTED' | 'WAIVED';

export type ActorType = 'HUMAN' | 'AUTOMATION' | 'ROVO_MCP';

export type McpPolicyMode = 'deidentify' | 'block';

export type TwgSourceStatus = 'TWG_LIVE' | 'DEGRADED';

export type GateStatus = 'BLOCKED' | 'CLEAN' | 'WAIVED';

export type AuditActionType =
  | 'VIOLATION_DETECTED'
  | 'REDACTED'
  | 'WAIVER_APPROVED'
  | 'WAIVER_DENIED'
  | 'MCP_DEIDENTIFIED'
  | 'MCP_BLOCKED'
  | 'POLICY_CHANGED'
  | 'BREACH_ESCALATED'
  | 'SCAN_CLEAN';

export interface ComplianceFinding {
  id: string;
  framework: FrameworkId;
  category: string;
  label: string;
  location: string;
  maskedPreview: string;
  tokenHmac: string;
  status: FindingStatus;
  redactedToken?: string;
  detectedAt: string;
}

export interface UnverifiedAttachment {
  id: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  warning: string;
}

export interface SpreadMatch {
  id: string;
  surface: 'JIRA' | 'CONFLUENCE';
  keyOrId: string;
  title: string;
  relationship: string;
  matchedCategories: string[];
  tokenHmac: string;
  status: 'EXPOSED' | 'REDACTED';
  url?: string;
}

export interface SpreadReport {
  source: TwgSourceStatus;
  sourceLabel: string;
  sourceDetail: string;
  scannedAt: string;
  matches: SpreadMatch[];
}

export interface RedactionNotice {
  redactedAt: string;
  redactedCount: number;
  actorDisplay: string;
  showHistoryPurgeNotice: boolean;
}

export interface WaiverRecord {
  id: string;
  approvedByAccountId: string;
  approvedByDisplay: string;
  reason: string;
  approvedAt: string;
  findingCount: number;
}

export interface WaiverState {
  authorAccountId: string;
  authorDisplay: string;
  currentAccountId: string;
  currentUserDisplay: string;
  currentUserIsAuthor: boolean;
  canApprove: boolean;
  sodNotice: string;
  activeWaiver: WaiverRecord | null;
}

export interface AuditLedgerEntry {
  id: string;
  seq: number;
  timestamp: string;
  issueKey: string;
  action: AuditActionType;
  actorAccountId: string;
  actorDisplay: string;
  actorType: ActorType;
  summary: string;
  prevHash: string;
  entryHash: string;
}

export interface CompliancePolicy {
  enabledFrameworks: FrameworkId[];
  mcpMode: McpPolicyMode;
  strictWorkflowGate: boolean;
  updatedAt: string;
  updatedBy: string;
}

export interface IssueGateState {
  allowed: boolean;
  status: GateStatus;
  openCount: number;
  badgeLabel: string;
  plainSummary: string;
}

export interface BreachClock {
  id: string;
  regulation: string;
  framework: FrameworkId;
  windowLabel: string;
  windowHours: number;
  firstDetectedAt: string;
  deadlineAt: string;
  remainingMs: number;
  remainingLabel: string;
  overdue: boolean;
  escalated: boolean;
  escalationReason: string | null;
  severity: 'CRITICAL' | 'WARNING' | 'ACTIVE';
}

export interface SafeContextSubstitution {
  id: string;
  framework: FrameworkId;
  category: string;
  label: string;
  location: string;
  maskedPreview: string;
  safeToken: string;
  status: FindingStatus;
}

export interface SafeContextPreview {
  activePolicyMode: McpPolicyMode;
  substitutions: SafeContextSubstitution[];
  deidentifyEnvelope: Record<string, unknown>;
  blockEnvelope: Record<string, unknown>;
}

export interface CustomOrgPattern {
  id: string;
  name: string;
  framework: FrameworkId;
  regex: string;
  token: string;
  enabled: boolean;
  createdAt: string;
  createdBy: string;
}

export interface PolicySandboxResult {
  persisted: false;
  scannedAt: string;
  durationMs: number;
  clean: boolean;
  frameworkCounts: Record<FrameworkId, number>;
  findings: ComplianceFinding[];
  breachClocks: BreachClock[];
  deidentifiedText: string;
  tokensApplied: string[];
  selfCheckPassed: boolean;
}

export interface IssueComplianceState {
  issueKey: string;
  projectKey: string;
  summary: string;
  gate: IssueGateState;
  frameworkCounts: Record<FrameworkId, number>;
  breachClocks: BreachClock[];
  safeContextPreview: SafeContextPreview;
  findings: ComplianceFinding[];
  unverifiedAttachments: UnverifiedAttachment[];
  spread: SpreadReport;
  redactionNotice: RedactionNotice | null;
  waiver: WaiverState;
  auditEntries: AuditLedgerEntry[];
  policy: CompliancePolicy;
  lastScannedAt: string;
  ledgerValid: boolean;
  escalationIssueKey: string | null;
}

export interface QueueIssueRow {
  issueKey: string;
  projectKey: string;
  summary: string;
  gateStatus: GateStatus;
  badgeLabel: string;
  frameworks: FrameworkId[];
  openFindings: number;
  redactedFindings: number;
  spreadMatches: number;
  unverifiedAttachments: number;
  breachClocks: BreachClock[];
  lastScannedAt: string;
}

export interface QueueMetrics {
  nonCompliantIssues: number;
  totalScannedIssues: number;
  redactedFindings: number;
  redactedIssues: number;
  humanActions: number;
  botActions: number;
  automationActions: number;
  rovoMcpActions: number;
  ledgerValid: boolean;
  ledgerEntryCount: number;
  ledgerTipHash: string;
}

export interface ComplianceQueueState {
  metrics: QueueMetrics;
  issues: QueueIssueRow[];
  policy: CompliancePolicy;
  customPatterns: CustomOrgPattern[];
  auditEntries: AuditLedgerEntry[];
  verifierCliCommand: string;
  generatedAt: string;
}

export interface AuditPacketExport {
  schemaVersion: string;
  exportedAt: string;
  siteLabel: string;
  zeroRawPhiAttestation: string;
  ledgerIntegrity: {
    valid: boolean;
    entryCount: number;
    genesisHash: string;
    tipHash: string;
  };
  metrics: QueueMetrics;
  policy: CompliancePolicy;
  issues: QueueIssueRow[];
  ledger: AuditLedgerEntry[];
}

export type McpToolName =
  | 'scan-issue-compliance'
  | 'get-safe-context'
  | 'trace-leak-blast-radius'
  | 'verify-retention-ledger'
  | 'list-noncompliant-issues';

export interface McpInvocationResult {
  tool: McpToolName;
  invokedAt: string;
  actorType: 'ROVO_MCP';
  mode: McpPolicyMode;
  status: 'OK' | 'DEIDENTIFIED' | 'BLOCKED';
  latencyMs: number;
  payload: Record<string, unknown>;
}

export interface ForgeViewContext {
  moduleKey?: string;
  accountId?: string;
  cloudId?: string;
  siteUrl?: string;
  extension?: {
    type?: string;
    issue?: {
      id?: string;
      key?: string;
    };
    project?: {
      id?: string;
      key?: string;
    };
  };
}
