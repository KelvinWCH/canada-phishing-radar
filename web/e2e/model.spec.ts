import type { ThresholdCheck } from '../src/app/shared/models/site-data.models';
import {
  formatCount,
  formatExactCount,
  formatPercent,
} from '../src/app/shared/formats/number-format';
import { demoCandidates, demoModel, expect, test } from './fixtures';

const WHOLE_NUMBER_FORMAT = new Intl.NumberFormat('en-CA', { maximumFractionDigits: 0 });

function formatWhole(count: number): string {
  return WHOLE_NUMBER_FORMAT.format(count);
}

function checkFor(level: ThresholdCheck['level']): ThresholdCheck {
  const check = demoModel.threshold_checks.find((candidate) => candidate.level === level);
  if (!check) {
    throw new Error(`The demo model has no ${level} threshold check`);
  }
  return check;
}

test('the header names the model, its trees and its features in one line', async ({ page }) => {
  await page.goto('/model');
  const meta = page.getByTestId('model-meta');
  await expect(meta).toContainText(demoModel.model_version);
  await expect(meta).toContainText(`LightGBM, ${formatWhole(demoModel.tree_count)} trees`);
  await expect(meta).toContainText(`${formatWhole(demoModel.feature_count)} features`);
  await expect(page.locator('main')).not.toContainText(demoModel.description);
});

test('a real published name shows the sum from its name score to its level', async ({ page }) => {
  await page.goto('/model');
  const steps = page.getByTestId('score-steps');
  await expect(steps).toContainText('LightGBM');
  const example = steps.getByTestId('score-example');
  await expect(example.locator('.term-label').first()).toHaveText('Name score');
  await expect(example.locator('.term-label').last()).toHaveText('Score');
  const values = (await example.locator('.term-value').allTextContents()).map((text) =>
    Number.parseFloat(text),
  );
  const score = values.at(-1) ?? Number.NaN;
  const total = values.slice(0, -1).reduce((sum, value) => sum + value, 0);
  expect(Math.round(total * 100)).toBe(Math.round(score * 100));
  await expect(example.getByTestId('risk-badge')).toHaveAttribute('data-level', 'high');
  const numbers = example.getByTestId('score-numbers');
  await expect(numbers.locator('tbody tr:not(.is-part)')).toHaveCount(values.length);
  await expect(numbers.locator('tbody tr').last().locator('td').last()).toHaveText(
    score.toFixed(2),
  );
  const sumLogOdds = await numbers
    .locator('tbody tr:not(.is-part) td:first-of-type')
    .allTextContents();
  const parsed = sumLogOdds.map((text) => Number.parseFloat(text.replace('−', '-')));
  const stepTotal = parsed.slice(0, -1).reduce((sum, value) => sum + value, 0);
  expect(Math.abs(stepTotal - (parsed.at(-1) ?? Number.NaN))).toBeLessThanOrEqual(0.02);
  await example.getByTestId('score-example-name').click();
  await expect(page).toHaveURL(/\/candidates\/[0-9a-f]{12}$/);
});

test('how often the name model is right reads as words, from the test names', async ({ page }) => {
  const high = checkFor('high');
  const medium = checkFor('medium');
  const testSplit = demoModel.split_row_counts.find((split) => split.split === 'test');
  await page.goto('/model');
  const figures = page.getByTestId('accuracy-figure');
  await expect(figures).toHaveCount(4);
  await expect(figures.nth(0)).toContainText(formatPercent(high.test_precision));
  await expect(figures.nth(0)).toContainText(
    `on ${formatExactCount(testSplit?.rows ?? 0)} held-out names`,
  );
  await expect(figures.nth(1)).toContainText(formatPercent(high.test_recall));
  await expect(figures.nth(1)).toContainText(
    `${formatPercent(medium.test_recall)} reached Medium or High`,
  );
  await expect(figures.nth(2)).toContainText(formatPercent(demoModel.metrics.roc_auc));
  await expect(figures.nth(3)).toContainText(formatCount(demoModel.training_rows));
});

test('the heaviest features show with their weights, and the table expands to all', async ({
  page,
}) => {
  const features = [...demoModel.feature_importance].sort(
    (left, right) => right.mean_abs_contribution - left.mean_abs_contribution,
  );
  const total = features.reduce((sum, feature) => sum + feature.mean_abs_contribution, 0);
  const [heaviest] = features;
  if (!heaviest) {
    throw new Error('The demo model lists no features');
  }
  await page.goto('/model');
  const rows = page.getByTestId('model-feature');
  await expect(rows).toHaveCount(Math.min(features.length, 8));
  await expect(rows.first().locator('th')).toContainText(heaviest.label);
  await expect(rows.first().getByTestId('feature-weight')).toHaveText(
    formatPercent(heaviest.mean_abs_contribution / total),
  );

  const toggle = page.getByTestId('features-toggle');
  if (features.length <= 8) {
    await expect(toggle).toHaveCount(0);
    return;
  }
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await toggle.click();
  await expect(rows).toHaveCount(features.length);
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(toggle).toHaveText('Show the top 8');
  await toggle.click();
  await expect(rows).toHaveCount(8);
});

test('the image model counts the captured pages that look like a brand', async ({ page }) => {
  const captured = demoCandidates.filter(
    (candidate) => (candidate.page?.screenshot ?? null) !== null,
  );
  const matched = demoCandidates.filter(
    (candidate) => (candidate.page?.brand_match ?? null) !== null,
  );
  await page.goto('/model');
  const now = page.getByTestId('image-model-now');
  await expect(now.getByTestId('image-match-count')).toHaveText(formatCount(matched.length));
  await expect(now).toContainText(`of ${formatCount(captured.length)} captured`);
  const examples = now.getByTestId('image-match');
  await expect(examples).toHaveCount(Math.min(matched.length, 3));
  if (matched.length > 0) {
    await examples.first().getByRole('link').click();
    await expect(page).toHaveURL(/\/candidates\/[0-9a-f]+$/);
  }
});

test('without overview.json the model still shows and the counts say so', async ({
  page,
  guard,
}) => {
  guard.expectedConsoleErrors.push(/status of 404/);
  await page.route('**/site-data/overview.json', async (route) => {
    await route.fulfill({ status: 404, body: 'Not found' });
  });
  await page.goto('/model');
  await expect(page.getByTestId('site-scores-unavailable')).toContainText(
    'The latest counts are unavailable right now.',
  );
  await expect(page.getByTestId('site-level-count')).toHaveCount(0);
  await expect(page.getByTestId('score-example')).toBeVisible();
  await expect(page.getByTestId('model-feature').first()).toBeVisible();
  await expect(page.getByTestId('load-error')).toHaveCount(0);
});

test('an invalid overview.json leaves the model page whole', async ({ page }) => {
  await page.route('**/site-data/overview.json', async (route) => {
    await route.fulfill({ json: { schema_version: 1, totals: 'not totals' } });
  });
  await page.goto('/model');
  await expect(page.getByTestId('site-scores-unavailable')).toBeVisible();
  await expect(page.getByTestId('model-features')).toBeVisible();
  await expect(page.getByTestId('load-error')).toHaveCount(0);
});

test('without candidates.json the image model says so and the rest shows', async ({
  page,
  guard,
}) => {
  guard.expectedConsoleErrors.push(/status of 404/);
  await page.route('**/site-data/candidates.json', async (route) => {
    await route.fulfill({ status: 404, body: 'Not found' });
  });
  await page.goto('/model');
  await expect(page.getByTestId('image-model-now')).toContainText(
    'The captured pages can’t be counted right now.',
  );
  await expect(page.getByTestId('score-example')).toContainText('A made-up example');
  await expect(page.getByTestId('model-feature').first()).toBeVisible();
  await expect(page.getByTestId('load-error')).toHaveCount(0);
});
