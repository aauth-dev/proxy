import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['src/__tests__/**/*.test.ts'],
    server: {
      deps: {
        // The AAuth client lives in @aauth/agent (aauth-dev/proxy#40). Inline
        // it so the tests' vi.mock('@hellocoop/httpsig') reaches its signed
        // requests, as it did when the client was src/agent.ts.
        inline: ['@aauth/agent'],
      },
    },
  },
})
