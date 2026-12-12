import type { Page } from '@playwright/test';
import type {
  LiveActivityFile,
  LookalikeSightingRecord,
} from '../src/app/shared/models/site-data.models';
import { formatExactCount } from '../src/app/shared/formats/number-format';
import {
  DEMO_NOW,
  demoCandidates,
  demoLive,
  demoSignalCandidates,
  expect,
  expectNetworkRevealed,
  test,
} from './fixtures';
import { LIVE_FILE_ROUTE, showTab, stoppedEarlier, timestamp } from './live-files';

const PUBLISHED_IDS = new Set(demoCandidates.map((candidate) => candidate.candidate_id));
const UNPUBLISHED = demoLive.newest_sightings
  .filter((sighting) => !PUBLISHED_IDS.has(sighting.candidate_id))
  .sort((first, second) => Date.parse(second.seen_at) - Date.parse(first.seen_at));
const FINISHED_TOTAL = demoLive.finished_minutes.reduce(
  (total, minute) => total + minute.certificates,
  0,
);
const RATE_TEXT = `${formatExactCount(Math.round(FINISHED_TOTAL / demoLive.finished_minutes.length))} certificates a minute`;

async function openRevealedMap(page: Page): Promise<void> {
  await page.goto('/');
  await expectNetworkRevealed(page);
}

async function searchFor(page: Page, sighting: LookalikeSightingRecord): Promise<void> {
  await page
    .getByTestId('network-search')
    .fill(sighting.display_domain_name.replaceAll('[.]', '.'));
}

test('the map shows names the stream just flagged as rings until a publish scores them', async ({
  page,
}) => {
  expect(UNPUBLISHED.length).toBeGreaterThan(0);
  await openRevealedMap(page);
  const stage = page.getByTestId('network-graph');
  const rings = stage.locator('[data-node-kind="sighting"]');
  await expect(rings).toHaveCount(UNPUBLISHED.length);
  for (const sighting of UNPUBLISHED) {
    await expect(stage.locator(`[data-id="${sighting.candidate_id}"]`)).toHaveAttribute(
      'data-node-kind',
      'sighting',
    );
  }
  await expect(stage.locator('[data-node-kind="candidate"]')).toHaveCount(
    demoSignalCandidates.length,
  );

  const status = page.getByTestId('network-live-status');
  await expect(status).toHaveAttribute('data-state', 'live');
  await expect(status).toHaveText(RATE_TEXT);
  await expect(page.getByTestId('legend-sighting')).toHaveText('Not scored yet');

  for (const sighting of UNPUBLISHED) {
    await searchFor(page, sighting);
    const result = page
      .getByTestId('network-search-results')
      .getByRole('button')
      .filter({ hasText: sighting.display_domain_name })
      .first();
    await expect(result).toContainText('just seen');
  }
});

test('a name the watcher has just flagged arrives on the map, named for a moment', async ({
  page,
}) => {
  await openRevealedMap(page);
  const stage = page.getByTestId('network-graph');
  await expect(stage.locator('[data-node-kind="sighting"]')).toHaveCount(UNPUBLISHED.length);
  await expect(page.getByTestId('network-callout')).toHaveCount(0);
  await expect(page.getByTestId('network-arrivals')).toHaveCount(0);

  const arrival: LookalikeSightingRecord = {
    candidate_id: 'feedfacecafe',
    display_domain_name: 'cedarwallet-refund-check[.]test',
    brand_id: 'cedar-wallet',
    brand_display_name: 'Cedar Wallet',
    match_kind: 'combo',
    seen_at: timestamp(DEMO_NOW.getTime() - 3_000),
    risk_score: 0.88,
    risk_level: 'high',
    reasons: [
      {
        feature: 'phishing_word_count',
        label: "2 phishing words, like 'refund'",
        contribution: 1.1,
      },
    ],
  };
  const rewritten: LiveActivityFile = {
    ...demoLive,
    generated_at: timestamp(DEMO_NOW.getTime() - 2_000),
    newest_sightings: [arrival, ...demoLive.newest_sightings].slice(0, 20),
  };
  await page.route(LIVE_FILE_ROUTE, (route) => route.fulfill({ json: rewritten }));
  await showTab(page);

  await expect(stage.locator('[data-node-kind="sighting"]')).toHaveCount(UNPUBLISHED.length + 1);
  await expect(stage.locator('[data-id="feedfacecafe"]')).toHaveAttribute('data-arrival', '');
  await expect(page.getByTestId('network-arrivals')).toHaveText('+1 new');
  const callout = page.getByTestId('network-callout');
  await expect(callout.getByTestId('suspected-text')).toHaveText(arrival.display_domain_name);
  await expect(callout).toContainText('Cedar Wallet');
});

test('a just-seen name says it is scored at the next publish, and links to nothing', async ({
  page,
}) => {
  const [newest] = UNPUBLISHED;
  if (!newest) {
    throw new Error('The demo live file has no unpublished sighting');
  }
  await openRevealedMap(page);
  await searchFor(page, newest);
  await page
    .getByTestId('network-search-results')
    .getByRole('button')
    .filter({ hasText: newest.display_domain_name })
    .first()
    .click();
  const readout = page.getByTestId('network-readout');
  await expect(readout.getByTestId('suspected-text').first()).toHaveText(
    newest.display_domain_name,
  );
  await expect(readout.getByTestId('network-sighting-note')).toContainText(
    'scored at the next publish',
  );
  await expect(readout.locator('a[href]')).toHaveCount(0);
  await expect(
    page.getByTestId('network-graph').locator(`[data-id="${newest.candidate_id}"]`),
  ).toHaveAttribute('data-state', 'focus');

  const texts = await page
    .locator(
      '[data-testid="network-side"], [data-testid="network-details"], [data-testid="network-graph"]',
    )
    .evaluateAll((elements) =>
      elements.map((element) => {
        const copy = element.cloneNode(true) as HTMLElement;
        copy.querySelectorAll('app-suspected-text').forEach((name) => {
          name.remove();
        });
        return copy.textContent.toLowerCase();
      }),
    );
  const hrefs = await page
    .locator('a[href]')
    .evaluateAll((anchors) => anchors.map((anchor) => anchor.getAttribute('href') ?? ''));
  for (const sighting of UNPUBLISHED) {
    const name = sighting.display_domain_name.toLowerCase();
    for (const text of texts) {
      expect(text).not.toContain(name);
      expect(text).not.toContain(name.replaceAll('[.]', '.'));
    }
    for (const href of hrefs) {
      expect(href.toLowerCase()).not.toContain(name.replaceAll('[.]', '.'));
    }
  }
});

test('a paused stream takes the rings away and says since when', async ({ page }) => {
  await page.route(LIVE_FILE_ROUTE, (route) =>
    route.fulfill({ json: stoppedEarlier(demoLive, 9) }),
  );
  await openRevealedMap(page);
  const status = page.getByTestId('network-live-status');
  await expect(status).toHaveAttribute('data-state', 'paused');
  await expect(status).toHaveText('Stream paused since 05:02 UTC');
  await expect(page.locator('[data-node-kind="sighting"]')).toHaveCount(0);
  await expect(page.getByTestId('legend-sighting')).toHaveCount(0);
  await expect(page.locator('[data-node-kind="candidate"]')).toHaveCount(
    demoSignalCandidates.length,
  );
});
