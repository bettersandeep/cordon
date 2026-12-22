import React, { useCallback, useState } from 'react';
import Button from '@atlaskit/button/new';
import App, { CordonMark } from '../App';
import type { McpPolicyMode } from '../types';
import {
  getPlaygroundContextSnapshot,
  resetPlaygroundSandbox,
  setPlaygroundContext,
  type PlaygroundActorPersona,
} from './forgeBridgeShim';
import { McpSafeContextDrawer } from './McpSafeContextDrawer';

export function PlaygroundShell(): React.JSX.Element {
  const initial = getPlaygroundContextSnapshot();
  const [viewMode, setViewMode] = useState<'issue' | 'global'>(initial.mode);
  const [activeIssueKey, setActiveIssueKey] = useState<string>(initial.activeIssueKey);
  const [persona, setPersona] = useState<PlaygroundActorPersona>(initial.persona);
  const [mcpMode, setMcpMode] = useState<McpPolicyMode>(initial.mcpMode);
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [refreshNonce, setRefreshNonce] = useState<number>(0);
  const [autoInvokeNonce, setAutoInvokeNonce] = useState<number>(0);
  const [resetNonce, setResetNonce] = useState<number>(0);

  const syncFromStore = useCallback(() => {
    const snap = getPlaygroundContextSnapshot();
    setMcpMode(snap.mcpMode);
    setRefreshNonce((prev) => prev + 1);
  }, []);

  const handleSelectIssue = useCallback((issueKey: string) => {
    setPlaygroundContext({ mode: 'issue', issueKey });
    setViewMode('issue');
    setActiveIssueKey(issueKey);
    setRefreshNonce((prev) => prev + 1);
  }, []);

  const handleSelectGlobal = useCallback(() => {
    setPlaygroundContext({ mode: 'global' });
    setViewMode('global');
    setRefreshNonce((prev) => prev + 1);
  }, []);

  const handlePersonaChange = useCallback((nextPersona: PlaygroundActorPersona) => {
    setPlaygroundContext({ persona: nextPersona });
    setPersona(nextPersona);
    setRefreshNonce((prev) => prev + 1);
  }, []);

  const handleReset = (): void => {
    resetPlaygroundSandbox();
    const snap = getPlaygroundContextSnapshot();
    setViewMode(snap.mode);
    setActiveIssueKey(snap.activeIssueKey);
    setPersona(snap.persona);
    setMcpMode(snap.mcpMode);
    setAutoInvokeNonce(0);
    setResetNonce((prev) => prev + 1);
    setRefreshNonce((prev) => prev + 1);
  };

  return (
    <div className="playground-root">
      {/* Light Jira Chrome Context Switcher */}
      <div className="sandbox-subnav">
        <div className="sandbox-subnav-left">
          <div className="sandbox-brand">
            <CordonMark size={18} />
            <span>Jira Cloud Sandbox</span>
          </div>
          <div className="sandbox-tabs" role="tablist" aria-label="Sandbox views">
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'issue' && activeIssueKey === 'CLIN-142'}
              className={
                viewMode === 'issue' && activeIssueKey === 'CLIN-142'
                  ? 'sandbox-tab sandbox-tab--active'
                  : 'sandbox-tab'
              }
              onClick={() => handleSelectIssue('CLIN-142')}
            >
              CLIN-142 (HIPAA/PCI)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'issue' && activeIssueKey === 'FIN-208'}
              className={
                viewMode === 'issue' && activeIssueKey === 'FIN-208'
                  ? 'sandbox-tab sandbox-tab--active'
                  : 'sandbox-tab'
              }
              onClick={() => handleSelectIssue('FIN-208')}
            >
              FIN-208 (PCI/AWS)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'issue' && activeIssueKey === 'PLAT-91'}
              className={
                viewMode === 'issue' && activeIssueKey === 'PLAT-91'
                  ? 'sandbox-tab sandbox-tab--active'
                  : 'sandbox-tab'
              }
              onClick={() => handleSelectIssue('PLAT-91')}
            >
              PLAT-91 (Clean Control)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'global'}
              className={viewMode === 'global' ? 'sandbox-tab sandbox-tab--active' : 'sandbox-tab'}
              onClick={handleSelectGlobal}
            >
              Global Compliance Queue
            </button>
          </div>
        </div>

        <div className="sandbox-subnav-right">
          <label className="sandbox-persona-label">
            <span>Acting as</span>
            <select
              className="ads-select sandbox-persona-select"
              value={persona}
              onChange={(event) => handlePersonaChange(event.target.value as PlaygroundActorPersona)}
            >
              <option value="author">Jordan Patel (Author - SoD Blocked)</option>
              <option value="privacy_officer">Dr. Elena Vance (Privacy Officer)</option>
            </select>
          </label>
          <Button
            appearance="default"
            spacing="compact"
            onClick={() => setDrawerOpen((prev) => !prev)}
          >
            {drawerOpen ? 'Hide MCP' : 'Test MCP'}
          </Button>
          <Button
            appearance="subtle"
            spacing="compact"
            onClick={handleReset}
          >
            Reset
          </Button>
        </div>
      </div>

      {/* Main Split Workspace */}
      <div className={drawerOpen ? 'playground-workspace playground-workspace--split' : 'playground-workspace'}>
        <main className="playground-main">
          <div className="playground-canvas">
            <App
              key={resetNonce}
              overrideMode={viewMode}
              overrideIssueKey={activeIssueKey}
              refreshNonce={refreshNonce}
              onSelectIssue={handleSelectIssue}
              onStateChange={syncFromStore}
            />
          </div>
        </main>

        {drawerOpen ? (
          <McpSafeContextDrawer
            activeIssueKey={activeIssueKey}
            mcpMode={mcpMode}
            autoInvokeNonce={autoInvokeNonce}
            resetNonce={resetNonce}
            onModeChange={(nextMode) => setMcpMode(nextMode)}
            onAfterInvoke={syncFromStore}
            onClose={() => setDrawerOpen(false)}
          />
        ) : null}
      </div>
    </div>
  );
}
