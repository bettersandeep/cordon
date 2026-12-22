import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function emitPlaygroundIndexHtml(): Plugin {
  return {
    name: 'cordon-emit-playground-index',
    closeBundle() {
      const outDir = path.resolve(__dirname, 'dist-playground');
      const sourceHtml = path.join(outDir, 'playground.html');
      const targetHtml = path.join(outDir, 'index.html');
      if (fs.existsSync(sourceHtml)) {
        fs.copyFileSync(sourceHtml, targetHtml);
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), emitPlaygroundIndexHtml()],
  base: './',
  resolve: {
    alias: {
      '@forge/bridge': path.resolve(__dirname, 'src/playground/forgeBridgeShim.ts'),
    },
  },
  build: {
    outDir: 'dist-playground',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: path.resolve(__dirname, 'playground.html'),
    },
  },
});
