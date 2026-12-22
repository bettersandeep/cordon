import React from 'react';
import { createRoot } from 'react-dom/client';
import '@atlaskit/css-reset';
import { setGlobalTheme } from '@atlaskit/tokens/set-global-theme';
import '../styles.css';
import './playground.css';
import { PlaygroundShell } from './PlaygroundShell';

void setGlobalTheme({ light: 'light', colorMode: 'light' });

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <React.StrictMode>
      <PlaygroundShell />
    </React.StrictMode>
  );
}
