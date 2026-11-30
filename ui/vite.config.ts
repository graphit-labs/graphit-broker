/// <reference types="vitest/config" />
import path from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { viteSingleFile } from 'vite-plugin-singlefile'

/**
 * The production build is one self-contained HTML file (scripts, styles and fonts inlined),
 * written where the Broker embeds it with `include_str!`. `npm run dev` serves the app with the
 * mock Broker (MSW) instead.
 */
export const EMBEDDED = path.resolve(__dirname, '../crates/broker-presence/assets/admin')

/** `npm run dev:broker` serves the app against a running Broker instead of the mocks. */
const BROKER = process.env.BROKER_URL ?? 'http://127.0.0.1:8080'

export default defineConfig(({ command, mode }) => ({
  base: '/admin/',
  plugins: [react(), tailwindcss(), ...(command === 'build' ? [viteSingleFile({ removeViteModuleLoader: true })] : [])],
  resolve: {
    alias: { '@': path.resolve(__dirname, './src') },
  },
  // public/ holds only the dev mock worker and favicon; the Broker serves its own favicon.
  publicDir: command === 'build' ? false : 'public',
  server: {
    port: 5174,
    strictPort: true,
    proxy:
      mode === 'broker'
        ? Object.fromEntries(['/admin/api', '/admin/auth', '/favicon.svg', '/oauth'].map((path) => [path, { target: BROKER }]))
        : undefined,
  },
  build: {
    outDir: process.env.ADMIN_UI_OUT_DIR ?? EMBEDDED,
    emptyOutDir: false,
    assetsInlineLimit: Number.MAX_SAFE_INTEGER,
    chunkSizeWarningLimit: 4096,
    reportCompressedSize: false,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
  },
}))
