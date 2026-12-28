import path from 'path'
import { defineConfig } from 'vitest/config'

// Pure logic (crypto) runs in Node: Web Crypto and hash-wasm work there too, no browser needed.
// The component tests use the browser setup in vite.config.ts (npm run test).
export default defineConfig({
  resolve: { alias: { '@': path.resolve(import.meta.dirname, './src') } },
  test: {
    environment: 'node',
    include: ['src/lib/crypto.test.ts'],
  },
})
