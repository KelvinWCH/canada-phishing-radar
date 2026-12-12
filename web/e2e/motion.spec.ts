import type { Locator } from '@playwright/test';
import { formatScore } from '../src/app/shared/formats/number-format';
import {
  demoCandidates,
  demoSignalCandidates,
  expect,
  expectNetworkRevealed,
  test,
} from './fixtures';

test("the map band's rate rolls up to its value, though the band sits along the bottom edge", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/');
  await expectNetworkRevealed(page);
  await expect(page.getByTestId('network-live-status').locator('app-rolling-number')).toHaveClass(
    /is-in-view/,
  );
});

test('the network reveals its names once, and at once under reduced motion', async ({ page }) => {
  await page.goto('/');
  await expectNetworkRevealed(page);
  await expect(page.locator('[data-node-kind="candidate"]').first()).toBeVisible();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/');
  await expectNetworkRevealed(page);
  await expect(page.locator('[data-node-kind="candidate"]').first()).toBeVisible();
  await expect(page.locator('app-network-graph .pulse')).toHaveCount(0);
});

test('the rings round the newest names ring a few times and rest, and pause while a name is lit', async ({
  page,
}) => {
  const [litCandidate] = demoSignalCandidates;
  if (!litCandidate) {
    throw new Error('the demo dataset has no candidate with signs of phishing');
  }
  const rings = page.getByTestId('network-graph').locator('.pulse');
  await page.goto('/');
  await expectNetworkRevealed(page);
  await expect(rings.first()).toBeAttached();
  const iterationCounts = await rings.evaluateAll((elements) =>
    elements.map((element) => getComputedStyle(element).animationIterationCount),
  );
  expect(iterationCounts.length).toBeGreaterThan(0);
  expect(iterationCounts).not.toContain('infinite');

  await page.goto(`/?focus=${litCandidate.candidate_id}`);
  await expectNetworkRevealed(page);
  await expect(rings.first()).toHaveCSS('visibility', 'hidden');
  await expect(rings.first()).toHaveCSS('animation-play-state', 'paused');
});

test('the accuracy dots below the fold pop in only once they are scrolled into view', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto('/how-it-works');
  const dots = page.getByTestId('model-accuracy').locator('app-dot-meter').first();
  await expect(dots).toBeAttached();
  await expect(dots).not.toHaveClass(/is-in-view/);
  await dots.scrollIntoViewIfNeeded();
  await expect(dots).toHaveClass(/is-in-view/);
});

test('the tour lights the step’s path as the reader steps, and never moves by itself', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/how-it-works');
  const tour = page.getByTestId('pipeline-tour');
  await page.waitForTimeout(3_200);
  await expect(tour.getByTestId('tour-step')).toHaveText('Step 1 of 5');
  await tour.getByTestId('tour-next').click();
  const newest = tour.locator('[data-testid="pipeline-lit-edge"].is-new');
  await expect(newest).toHaveCount(3);
  const animations = await newest.evaluateAll((elements) =>
    elements.map(
      (element) =>
        `${getComputedStyle(element).animationName} ${getComputedStyle(element).animationDuration} ${getComputedStyle(element).animationDelay}`,
    ),
  );
  expect(animations).toEqual(['pr-fade 0.36s 0s', 'pr-fade 0.36s 0s', 'pr-fade 0.36s 0.3s']);
  const filter = tour.locator('[data-testid="pipeline-node"][data-node="filter"]');
  expect(await filter.evaluate((element) => getComputedStyle(element).animationName)).toMatch(
    /node-arrive$/,
  );
  const indicator = tour.locator('.tab-indicator');
  await expect
    .poll(async () => indicator.evaluate((element) => getComputedStyle(element).transform))
    .not.toBe('none');
  expect(await indicator.evaluate((element) => getComputedStyle(element).transitionProperty)).toBe(
    'transform',
  );
});

test('pointing at a box opens its card with a short drop, and another box opens its own card in place', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/how-it-works');
  const tour = page.getByTestId('pipeline-tour');
  const node = (id: string): Locator =>
    tour.locator(`[data-testid="pipeline-node"][data-node="${id}"]`);
  await node('queue').hover();
  const tip = tour.getByTestId('pipeline-tip');
  await expect(tip).toBeVisible();
  expect(await tip.evaluate((element) => getComputedStyle(element).animationName)).toMatch(
    /tip-open$/,
  );
  expect(await tip.evaluate((element) => getComputedStyle(element).transitionDuration)).toBe('0s');
  const before = await tip.evaluate((element) => getComputedStyle(element).transform);
  await node('sandbox').hover();
  await expect(tip).toContainText('Sandbox');
  expect(await tip.evaluate((element) => getComputedStyle(element).transform)).not.toBe(before);
  expect(await tip.evaluate((element) => getComputedStyle(element).animationName)).toMatch(
    /tip-open$/,
  );
});

test('the score meter shows the score at once, with no count or wipe', async ({ page }) => {
  const [candidate] = demoCandidates;
  if (!candidate) {
    throw new Error('the demo dataset has no candidates');
  }
  await page.goto(`/candidates/${candidate.candidate_id}`);
  const meter = page.getByTestId('score-meter');
  await expect(meter.locator('.score')).toHaveText(formatScore(candidate.risk_score));
  const animations = await meter
    .locator('.fill, .rider')
    .evaluateAll((elements) => elements.map((element) => getComputedStyle(element).animationName));
  expect(animations).toEqual(['none', 'none']);
});

test('the tour leads to the full record by id', async ({ page }) => {
  await page.goto('/how-it-works');
  const part = page.getByTestId('tour-example');
  const exampleName = (await part.locator('.example-name').innerText()).trim();
  await part.getByTestId('tour-example-link').click();
  await expect(page).toHaveURL(/\/candidates\/[0-9a-f]{12}$/);
  await expect(page.getByTestId('candidate-title')).toHaveText(exampleName);
});
