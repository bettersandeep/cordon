import React, { useCallback, useEffect, useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import SectionMessage from '@atlaskit/section-message';
import { token } from '@atlaskit/tokens';
import type { McpInvocationResult, McpPolicyMode, McpToolName } from '../types';
import { invokeMcpTool, setPlaygroundMcpMode } from './forgeBridgeShim';

export interface McpSafeContextDrawerProps {
  activeIssueKey: string;
  mcpMode: McpPolicyMode;
  autoInvokeNonce: number;
  resetNonce: number;
  onModeChange: (mode: McpPolicyMode) => void;
  onAfterInvoke: () => void;
  onClose?: () => void;
}

const MCP_TOOLS: Array<{
  name: McpToolName;
  shortLabel: string;
  description: string;
  primary?: boolean;
}> = [
  {
    name: 'get-safe-context',
    shortLabel: 'get-safe-context',
    description: 'Returns Safe Harbor de-identified context ([PATIENT_1], [MRN_1]) or hard-blocks under strict policy.',
    primary: true,
  },
  {
    name: 'scan-issue-compliance',
    shortLabel: 'scan-issue-compliance',
    description: 'Runs deterministic HIPAA, PCI-DSS, ISO 27001, and GDPR inspection with zero raw PHI returned.',
  },
  {
    name: 'trace-leak-blast-radius',
    shortLabel: 'trace-leak-blast-radius',
    description: 'Checks Teamwork Graph / REST links for matching salted HMAC-SHA256 token digests.',
  },
  {
    name: 'verify-retention-ledger',
    shortLabel: 'verify-retention-ledger',
    description: 'Recomputes the SHA-256 hash chain and counts Human vs Automation vs Rovo MCP entries.',
  },
  {
    name: 'list-noncompliant-issues',
    shortLabel: 'list-noncompliant-issues',
    description: 'Lists every currently blocked issue across regulated projects.',
  },
];

function extractSubstitutedTokens(result: McpInvocationResult | null): string[] {
  if (!result || result.tool !== 'get-safe-context') {
    return [];
  }
  const tokens = result.payload.tokensSubstituted;
  if (!Array.isArray(tokens)) {
    return [];
  }
  return tokens.filter((item): item is string => typeof item === 'string');
}

function extractSafeDescription(result: McpInvocationResult | null): {
  description: string | null;
  latestComment: string | null;
} {
  if (!result || result.tool !== 'get-safe-context') {
    return { description: null, latestComment: null };
  }
  const safeContext = result.payload.safeContext as
    | { description?: string; latestComment?: string | null }
    | undefined;
  return {
    description: typeof safeContext?.description === 'string' ? safeContext.description : null,
    latestComment: typeof safeContext?.latestComment === 'string' ? safeContext.latestComment : null,
  };
}

export function McpSafeContextDrawer({
  activeIssueKey,
  mcpMode,
  autoInvokeNonce,
  resetNonce,
  onModeChange,
  onAfterInvoke,
  onClose,
}: McpSafeContextDrawerProps): React.JSX.Element {
  const [selectedTool, setSelectedTool] = useState<McpToolName>('get-safe-context');
  const [running, setRunning] = useState<boolean>(false);
  const [result, setResult] = useState<McpInvocationResult | null>(null);

  useEffect(() => {
    if (resetNonce > 0) {
      setResult(null);
      setSelectedTool('get-safe-context');
    }
  }, [resetNonce]);

  const runTool = useCallback(
    async (tool: McpToolName, modeOverride?: McpPolicyMode) => {
      setSelectedTool(tool);
      setRunning(true);
      try {
        const response = await invokeMcpTool(tool, {
          issueKey: activeIssueKey,
          modeOverride: modeOverride ?? mcpMode,
        });
        setResult(response);
        onAfterInvoke();
      } finally {
        setRunning(false);
      }
    },
    [activeIssueKey, mcpMode, onAfterInvoke]
  );

  useEffect(() => {
    if (autoInvokeNonce > 0) {
      void runTool('get-safe-context');
    }
  }, [autoInvokeNonce, runTool]);

  const handleToggleMode = (nextMode: McpPolicyMode): void => {
    setPlaygroundMcpMode(nextMode);
    onModeChange(nextMode);
    onAfterInvoke();
    if (result && result.tool === 'get-safe-context') {
      void runTool('get-safe-context', nextMode);
    }
  };

  const tokens = extractSubstitutedTokens(result);
  const safeText = extractSafeDescription(result);

  return (
    <aside className="mcp-drawer" aria-label="Safe-Context MCP Drawer">
      <div className="mcp-drawer-header">
        <div className="mcp-drawer-title-block">
          <div className="cordon-title-row">
            <h2 className="mcp-drawer-title">Safe-Context MCP</h2>
            <Lozenge appearance="inprogress">cordon-mcp</Lozenge>
          </div>
          <p className="mcp-drawer-sub">
            Invoke all 5 Rovo / Claude Code MCP tools live against{' '}
            <span className="mono">{activeIssueKey}</span>.
          </p>
        </div>
        {onClose ? (
          <Button
            appearance="subtle"
            spacing="compact"
            onClick={onClose}
            aria-label="Close Safe-Context MCP drawer"
          >
            Hide
          </Button>
        ) : null}
      </div>

      <div className="mcp-drawer-body">
        {/* Live MCP Firewall Mode Toggle */}
        <div className="mcp-mode-bar">
          <span className="mcp-section-label">Firewall Policy</span>
          <div className="mcp-mode-toggle" role="group" aria-label="MCP firewall mode">
            <button
              type="button"
              className={
                mcpMode === 'deidentify'
                  ? 'mcp-mode-btn mcp-mode-btn--active'
                  : 'mcp-mode-btn'
              }
              onClick={() => handleToggleMode('deidentify')}
            >
              De-identify
            </button>
            <button
              type="button"
              className={
                mcpMode === 'block'
                  ? 'mcp-mode-btn mcp-mode-btn--active-block'
                  : 'mcp-mode-btn'
              }
              onClick={() => handleToggleMode('block')}
            >
              Block
            </button>
          </div>
        </div>

        {/* 5 MCP Tool buttons */}
        <div className="mcp-tool-list" role="list">
          {MCP_TOOLS.map((tool) => {
            const isSelected = selectedTool === tool.name;
            return (
              <button
                key={tool.name}
                type="button"
                className={
                  isSelected
                    ? 'mcp-tool-btn mcp-tool-btn--selected'
                    : 'mcp-tool-btn'
                }
                disabled={running}
                onClick={() => void runTool(tool.name)}
              >
                <div className="mcp-tool-btn-top">
                  <span className="mono mcp-tool-name">{tool.shortLabel}</span>
                  <span className="mcp-tool-run">
                    {running && isSelected ? 'Running...' : 'Invoke'}
                  </span>
                </div>
                <span className="mcp-tool-desc">{tool.description}</span>
              </button>
            );
          })}
        </div>

        {/* Result Envelope */}
        <div className="mcp-result-card">
          <div className="mcp-result-header">
            <span className="mcp-section-label">
              {result ? `Response: ${result.tool}` : 'MCP Response Preview'}
            </span>
            {result ? (
              <div className="cordon-meta-chips">
                <Lozenge
                  appearance={
                    result.status === 'BLOCKED'
                      ? 'removed'
                      : result.status === 'DEIDENTIFIED'
                        ? 'inprogress'
                        : 'success'
                  }
                  isBold={result.status === 'BLOCKED'}
                >
                  {result.status}
                </Lozenge>
                <Lozenge appearance="moved">ROVO MCP</Lozenge>
                <span className="hash-cell">{result.latencyMs} ms</span>
              </div>
            ) : null}
          </div>

          {!result ? (
            <div className="mcp-result-empty">
              Click <strong>get-safe-context</strong> above (or Step 2 in the tour rail) to watch Cordon
              de-identify <span className="mono">Jane Doe</span> to{' '}
              <span className="mono">[PATIENT_1]</span> and <span className="mono">MRN-884120</span> to{' '}
              <span className="mono">[MRN_1]</span> in real time.
            </div>
          ) : (
            <div className="mcp-result-body">
              {tokens.length > 0 ? (
                <div className="mcp-token-banner">
                  <div className="mcp-token-banner-title">
                    Safe Harbor Tokens Returned to AI (Zero Raw PHI)
                  </div>
                  <div className="cordon-meta-chips">
                    {tokens.map((tok) => (
                      <span key={tok} className="masked-chip">
                        {tok}
                      </span>
                    ))}
                  </div>
                  {safeText.description ? (
                    <p className="mcp-safe-preview">{safeText.description}</p>
                  ) : null}
                  {safeText.latestComment ? (
                    <p className="mcp-safe-preview">
                      <strong>Comment:</strong> {safeText.latestComment}
                    </p>
                  ) : null}
                </div>
              ) : null}

              {result.status === 'BLOCKED' ? (
                <div style={{ marginBottom: token('space.150', '12px') }}>
                  <SectionMessage appearance="error" title="BLOCKED_UNREDACTED_PHI">
                    <p>
                      Strict MCP Block mode prevented external AI access and logged an MCP_BLOCKED audit row.
                    </p>
                  </SectionMessage>
                </div>
              ) : null}

              <pre className="mcp-json-pre mono">
                {JSON.stringify(result.payload, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
