/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'opaque-gate-python-kit.zip', prefix: 'opaque-gate-python-kit' }),
  ],
  base: '/crypto-lab-opaque-gate/',
  build: {
    target: 'esnext',
    minify: 'oxc',
    outDir: 'dist'
  },
  test: {
    // Unit/KAT suite only. The Playwright a11y e2e lives in e2e/ and is
    // driven by `npm run test:a11y`, never collected by vitest.
    include: ['tests/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**']
  }
});
