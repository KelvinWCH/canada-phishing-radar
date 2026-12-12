import type { Request } from '@playwright/test';
import {
  DEMO_NOW,
  ROUTES,
  candidateWithScreenshot,
  demoCandidates,
  demoPipelineHealth,
  expect,
  test,
} from './fixtures';
import { PUBLIC_DATA_ORIGIN, PUBLIC_SITE_ORIGIN } from './public-origins';

function isDataRequest(request: Request): boolean {
  return /\.(?:json|png)$/.test(new URL(request.url()).pathname);
}

for (const route of ROUTES) {
  test(`${route.name} renders from the bucket's origin`, async ({ page }) => {
    const dataRequests: string[] = [];
    page.on('request', (request) => {
      if (isDataRequest(request)) {
        dataRequests.push(request.url());
      }
    });
    await page.goto(route.path);
    await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
    await expect(page.getByTestId('load-error')).toHaveCount(0);
    expect(dataRequests.length).toBeGreaterThan(0);
    for (const url of dataRequests) {
      expect(url.startsWith(`${PUBLIC_DATA_ORIGIN}/`), url).toBe(true);
    }
  });
}

test('the site sends the LAN headers, with the bucket allowed for data and images only', async ({
  request,
}) => {
  for (const path of ['/', '/how-it-works', '/candidates/0123456789ab']) {
    const response = await request.get(`${PUBLIC_SITE_ORIGIN}${path}`);
    expect(response.status()).toBe(200);
    const headers = response.headers();
    const policy = headers['content-security-policy'] ?? '';
    expect(policy).toContain(`connect-src 'self' ${PUBLIC_DATA_ORIGIN};`);
    expect(policy).toContain(`img-src 'self' ${PUBLIC_DATA_ORIGIN};`);
    expect(policy).toContain("script-src 'self';");
    expect(policy).toContain("default-src 'self';");
    expect(policy).toMatch(/frame-ancestors 'none'$/);
    expect(policy.split(PUBLIC_DATA_ORIGIN)).toHaveLength(3);
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['referrer-policy']).toBe('no-referrer');
    expect(headers['x-robots-tag']).toBe('noindex, nofollow');
    const html = await response.text();
    expect(html).toContain(`<meta name="phishing-radar-data-url" content="${PUBLIC_DATA_ORIGIN}/"`);
    expect(html).toContain(`connect-src 'self' ${PUBLIC_DATA_ORIGIN};`);
  }
});

test('the bucket answers the site’s origin alone, with each file’s caching', async ({
  request,
}) => {
  const fromSite = await request.get(`${PUBLIC_DATA_ORIGIN}/manifest.json`, {
    headers: { Origin: PUBLIC_SITE_ORIGIN },
  });
  expect(fromSite.headers()['access-control-allow-origin']).toBe(PUBLIC_SITE_ORIGIN);
  expect(fromSite.headers()['cache-control']).toBe('public, max-age=60');
  const live = await request.get(`${PUBLIC_DATA_ORIGIN}/live.json`, {
    headers: { Origin: PUBLIC_SITE_ORIGIN },
  });
  expect(live.headers()['cache-control']).toBe('public, max-age=10');
  const fromElsewhere = await request.get(`${PUBLIC_DATA_ORIGIN}/manifest.json`, {
    headers: { Origin: 'https://elsewhere.example' },
  });
  expect(fromElsewhere.headers()['access-control-allow-origin']).toBeUndefined();
});

test('About shows the status and the machine’s memory, without the VPN exit, checks or disk use', async ({
  page,
}) => {
  await page.goto('/about');
  await expect(page.getByTestId('public-copy-note')).toHaveCount(0);
  const cards = page.getByTestId('status-card');
  await expect(cards).toHaveCount(4);
  const device = demoPipelineHealth.device;
  if (device === null || device === undefined) {
    throw new Error('the demo publishes no machine');
  }
  await expect(page.getByTestId('memory-used')).toContainText('of 8.0 GB');
  await expect(page.getByTestId('device-name')).toHaveText(device.name ?? '');
  await expect(page.getByRole('heading', { name: 'Storage' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'VPN' })).toHaveCount(0);
  if (demoPipelineHealth.vpn.exit_city !== null) {
    await expect(page.locator('main')).not.toContainText(demoPipelineHealth.vpn.exit_city);
  }
  await expect(page.getByTestId('job-row')).toHaveCount(demoPipelineHealth.jobs.length);
  for (const job of demoPipelineHealth.jobs) {
    if (job.state !== 'ok' && job.message !== null) {
      await expect(page.locator('main')).not.toContainText(job.message);
    }
  }
  await expect(page.locator('main')).not.toContainText(/mullvad|resolver/i);
});

test('the fine print names the corrections address as plain text, never a link', async ({
  page,
}) => {
  await page.goto('/how-it-works');
  const contact = page.getByTestId('corrections-contact');
  await expect(contact).toHaveText('corrections@example.org');
  await expect(page.locator('a[href^="mailto:"]')).toHaveCount(0);
  await expect(page.getByTestId('suspected-notice')).toContainText('not affiliated');
});

test('the live view polls live.json from the bucket', async ({ page }) => {
  const livePoll = page.waitForRequest(`${PUBLIC_DATA_ORIGIN}/live.json`);
  await page.goto('/');
  await livePoll;
  await expect(page.getByTestId('network-live-status')).toHaveAttribute('data-state', 'live');
});

test('a captured candidate shows no screenshot, and none is fetched', async ({ page }) => {
  const imageRequests: string[] = [];
  page.on('request', (request) => {
    if (request.resourceType() === 'image' || request.url().endsWith('.png')) {
      imageRequests.push(request.url());
    }
  });
  await page.goto(`/candidates/${candidateWithScreenshot.candidate_id}`);
  await expect(page.getByTestId('page-capture')).toBeVisible();
  await expect(page.getByTestId('page-capture').locator('.capture-image')).toHaveCount(0);
  await expect(page.locator('main img')).toHaveCount(0);
  expect(imageRequests.filter((url) => url.endsWith('.png'))).toEqual([]);
});

test('the Model page counts the matched pages without a count of captured pages', async ({
  page,
}) => {
  const matched = demoCandidates.filter(
    (candidate) => (candidate.page?.brand_match ?? null) !== null,
  );
  await page.goto('/model');
  const now = page.getByTestId('image-model-now');
  await expect(now.getByTestId('image-match-count')).toHaveText(matched.length.toString());
  await expect(now).toContainText(/captured pages? looks? like a brand/);
  await expect(now).not.toContainText(/of \d[\d,]* captured/);
});

test('live data an hour past its last publish reads as paused', async ({ page }) => {
  await page.route(`${PUBLIC_DATA_ORIGIN}/manifest.json`, async (route) => {
    const response = await route.fetch();
    const manifest = (await response.json()) as Record<string, unknown>;
    await route.fulfill({ response, json: { ...manifest, dataset_kind: 'live' } });
  });
  await page.clock.setFixedTime(new Date(DEMO_NOW.getTime() + 3 * 60 * 60 * 1000));
  await page.goto('/model');
  const freshness = page.getByTestId('data-freshness').first();
  await expect(freshness).toContainText('Paused · updated 3 h ago');
});
