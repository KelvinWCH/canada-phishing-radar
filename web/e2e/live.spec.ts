import { formatCount, formatExactCount } from '../src/app/shared/formats/number-format';
import { measureCertificateRate } from '../src/app/shared/views/certificate-rate-view';
import { demoLive, demoOverview, expect, test } from './fixtures';
import { LIVE_FILE_ROUTE, showTab, stoppedEarlier } from './live-files';

test('How it works shows the stream’s rate on the certificates box while it is live', async ({
  page,
}) => {
  const rate = measureCertificateRate(demoLive);
  if (rate === null) {
    throw new Error('the demo live.json has no finished minute');
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/how-it-works');
  const caption = page.locator('.caption[data-node="certificates"]');
  await expect(caption).toHaveText(`${formatExactCount(Math.round(rate))} a minute, live`);

  await page.route(LIVE_FILE_ROUTE, (route) =>
    route.fulfill({ json: stoppedEarlier(demoLive, 10) }),
  );
  await page.goto('/how-it-works');
  await expect(caption).toHaveText(`${formatCount(demoOverview.totals.certificates_24h)} in 24 h`);
});

test('the map stops polling while the tab is hidden and starts again when it is shown', async ({
  page,
}) => {
  let pollCount = 0;
  page.on('request', (request) => {
    if (new URL(request.url()).pathname === '/site-data/live.json') {
      pollCount += 1;
    }
  });
  await page.goto('/');
  await expect.poll(() => pollCount).toBeGreaterThan(0);
  await showTab(page, 'hidden');
  const countWhenHidden = pollCount;
  await page.waitForTimeout(11_000);
  expect(pollCount).toBe(countWhenHidden);
  await showTab(page, 'visible');
  await expect.poll(() => pollCount).toBe(countWhenHidden + 1);
});
