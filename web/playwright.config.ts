import { defineConfig, devices } from '@playwright/test';

import type { GuardOptions } from './e2e/fixtures';
import { PUBLIC_DATA_ORIGIN, PUBLIC_SITE_ORIGIN } from './e2e/public-origins';

export default defineConfig<GuardOptions>({
  testDir: './e2e',
  outputDir: './test-results',
  fullyParallel: true,
  workers: 2,
  retries: 0,
  forbidOnly: true,
  reporter: [['list']],
  timeout: 45_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL: 'http://127.0.0.1:4300',
    locale: 'en-CA',
    timezoneId: 'UTC',
    trace: 'off',
    screenshot: 'off',
    video: 'off',
    serviceWorkers: 'block',
  },
  projects: [
    {
      name: 'chromium',
      testIgnore: /public-site\.spec\.ts$/,
      use: { ...devices['Desktop Chrome'] },
    },
    {
      name: 'public',
      testMatch: /public-site\.spec\.ts$/,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: PUBLIC_SITE_ORIGIN,
        allowedOrigins: [PUBLIC_SITE_ORIGIN, PUBLIC_DATA_ORIGIN],
      },
    },
  ],
  webServer: [
    {
      command: 'node scripts/serve-dist.mjs',
      url: 'http://127.0.0.1:4300/site-data/manifest.json',
      reuseExistingServer: false,
      timeout: 30_000,
      stdout: 'ignore',
      stderr: 'pipe',
    },
    {
      command: 'node scripts/serve-public-preview.mjs',
      url: `${PUBLIC_DATA_ORIGIN}/manifest.json`,
      reuseExistingServer: false,
      timeout: 30_000,
      stdout: 'ignore',
      stderr: 'pipe',
    },
  ],
});
