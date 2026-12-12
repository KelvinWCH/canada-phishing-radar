import type { Locator, Page } from '@playwright/test';
import type { CandidateRecord } from '../src/app/shared/models/site-data.models';
import { formatCount, formatExactCount } from '../src/app/shared/formats/number-format';
import {
  demoCandidates,
  demoModel,
  demoOverview,
  demoPipelineHealth,
  demoReviews,
  expect,
  test,
} from './fixtures';

const VERBS = ['Watch', 'Spot', 'Score', 'Check', 'Publish'];
const OUTCOMES = ['phishing_signs', 'unclear', 'probably_legitimate'];
const CERTIFICATE_SOURCES: ReadonlySet<string> = new Set([
  'certificate_stream',
  'crt_sh',
  'certificate_backfill',
]);
const DAY_MILLISECONDS = 86_400_000;

function nameLevelOf(candidate: CandidateRecord): string {
  return candidate.combined_score?.name_level ?? candidate.risk_level;
}

function hasVisualMatch(candidate: CandidateRecord): boolean {
  return (candidate.page?.brand_match ?? null) !== null;
}

function isFromCertificateLogs(candidate: CandidateRecord): boolean {
  return candidate.sources.some((source) => CERTIFICATE_SOURCES.has(source));
}

function hasRegistrationFacts(candidate: CandidateRecord): boolean {
  const registration = candidate.registration;
  return (
    registration !== null && (registration.registered_on !== null || registration.age_days !== null)
  );
}

function expectedExample(): CandidateRecord {
  for (const outcome of OUTCOMES) {
    const [best] = demoCandidates
      .filter((candidate) => candidate.assessment.outcome === outcome)
      .sort(
        (first, second) =>
          Number(hasVisualMatch(second)) - Number(hasVisualMatch(first)) ||
          Number(isFromCertificateLogs(second)) - Number(isFromCertificateLogs(first)) ||
          Number(second.page !== null) - Number(first.page !== null) ||
          Number(hasRegistrationFacts(second)) - Number(hasRegistrationFacts(first)) ||
          Date.parse(second.first_seen_at) - Date.parse(first.first_seen_at) ||
          first.candidate_id.localeCompare(second.candidate_id),
      );
    if (best) {
      return best;
    }
  }
  throw new Error('the demo dataset has no candidates');
}

interface Box {
  readonly text: string;
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
}

async function readBoxes(marks: Locator): Promise<Box[]> {
  return marks.evaluateAll((elements) =>
    elements.map((element) => {
      const box = element.getBoundingClientRect();
      return {
        text: element.textContent.replace(/\s+/g, ' ').trim(),
        left: box.left,
        top: box.top,
        right: box.right,
        bottom: box.bottom,
      };
    }),
  );
}

function findOverlaps(boxes: readonly Box[]): string[] {
  const overlaps: string[] = [];
  boxes.forEach((first, index) => {
    for (const second of boxes.slice(index + 1)) {
      const isApart =
        first.right <= second.left + 0.5 ||
        second.right <= first.left + 0.5 ||
        first.bottom <= second.top + 0.5 ||
        second.bottom <= first.top + 0.5;
      if (!isApart) {
        overlaps.push(`${first.text} overlaps ${second.text}`);
      }
    }
  });
  return overlaps;
}

async function findOutside(marks: Locator, frame: Locator): Promise<string[]> {
  const frameBox = await frame.boundingBox();
  if (!frameBox) {
    throw new Error('The frame is not on the page');
  }
  return (await readBoxes(marks))
    .filter(
      (box) =>
        box.left < frameBox.x - 0.5 ||
        box.right > frameBox.x + frameBox.width + 0.5 ||
        box.top < frameBox.y - 0.5 ||
        box.bottom > frameBox.y + frameBox.height + 0.5,
    )
    .map((box) => box.text);
}

function tourOf(page: Page): Locator {
  return page.getByTestId('pipeline-tour');
}

function nodeOf(page: Page, id: string): Locator {
  return tourOf(page).locator(`[data-testid="pipeline-node"][data-node="${id}"]`);
}

async function expectStep(page: Page, index: number): Promise<void> {
  const tour = tourOf(page);
  await expect(tour.getByTestId('tour-step')).toHaveText(`Step ${String(index + 1)} of 5`);
  await expect(tour.getByTestId('tour-tab').nth(index)).toHaveAttribute('aria-selected', 'true');
}

test.describe('on a wide screen', () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  test('the tour opens on Watch, with five tabs and the diagram read left to right', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    const tabs = tour.getByTestId('tour-tab');
    await expect(tabs).toHaveCount(5);
    for (const [index, verb] of VERBS.entries()) {
      await expect(tabs.nth(index).locator('.tab-title')).toHaveText(
        `${String(index + 1)}. ${verb}`,
      );
    }
    await expectStep(page, 0);
    const diagram = tour.getByTestId('pipeline-diagram');
    await expect(diagram).toHaveAttribute('data-layout', 'wide');
    const nodes = diagram.getByTestId('pipeline-node');
    await expect(nodes).toHaveCount(14);
    await expect(
      diagram.locator('[data-testid="pipeline-node"][data-state="current"]'),
    ).toHaveCount(2);
    await expect(tour.getByTestId('tour-inside')).toContainText('Certificates');
    await expect(tour.getByTestId('tour-count')).toHaveText(
      formatCount(demoOverview.totals.certificates_24h),
    );
    await expect(tour.getByTestId('tour-counts')).toContainText(
      `${formatCount(demoOverview.totals.reported_urls_24h)} reported URLs`,
    );
    expect(findOverlaps(await readBoxes(nodes))).toEqual([]);
    expect(await findOutside(nodes, tour)).toEqual([]);
  });

  test('nothing moves by itself; Next, Back, the tabs, the keys and the boxes move the step', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    await page.waitForTimeout(3_200);
    await expectStep(page, 0);
    await expect(tour.getByTestId('tour-back')).toBeDisabled();

    await tour.getByTestId('tour-next').click();
    await expectStep(page, 1);
    await expect(tour.getByTestId('tour-next')).toHaveText(/Score/);
    await tour.getByTestId('tour-back').click();
    await expectStep(page, 0);

    const tabs = tour.getByTestId('tour-tab');
    await tabs.nth(0).focus();
    await page.keyboard.press('ArrowRight');
    await expectStep(page, 1);
    await expect(tabs.nth(1)).toBeFocused();
    await page.keyboard.press('End');
    await expectStep(page, 4);
    await expect(tour.getByTestId('tour-next')).toHaveText(/Start again/);
    await tour.getByTestId('tour-next').click();
    await expectStep(page, 0);

    await tabs.nth(2).click();
    await expectStep(page, 2);
    await nodeOf(page, 'second_look').click();
    await expectStep(page, 3);
    await expect(nodeOf(page, 'second_look')).toHaveAttribute('data-state', 'current');
    await expect(nodeOf(page, 'score')).toHaveAttribute('data-state', 'passed');
    await expect(nodeOf(page, 'site')).toHaveAttribute('data-state', 'ahead');
  });

  test('the path to the step is lit, one more stretch with each step', async ({ page }) => {
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    const lit = tour.getByTestId('pipeline-lit-edge');
    for (const [index, count] of [0, 3, 4, 13, 17].entries()) {
      await tour.getByTestId('tour-tab').nth(index).click();
      await expect(lit).toHaveCount(count);
    }
  });

  test('each step counts what it did, with the time the count covers', async ({ page }) => {
    const since = Date.parse(demoOverview.generated_at) - DAY_MILLISECONDS;
    const highByName = demoCandidates.filter(
      (candidate) =>
        Date.parse(candidate.first_seen_at) >= since && nameLevelOf(candidate) === 'high',
    ).length;
    const { totals } = demoOverview;
    const expected = [
      ['Last 24 hours', formatCount(totals.certificates_24h), 'certificates'],
      ['Last 24 hours', formatCount(totals.new_24h), 'lookalikes'],
      ['Last 24 hours', formatCount(highByName), 'scored high risk'],
      [
        'Last 24 hours',
        formatCount(demoPipelineHealth.sandbox.captures_24h),
        'pages opened in the sandbox',
      ],
      ['On the site now', formatCount(totals.candidates), 'suspected lookalikes'],
    ] as const;
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    const counts = tour.getByTestId('tour-counts');
    for (const [index, [windowLabel, count, label]] of expected.entries()) {
      await tour.getByTestId('tour-tab').nth(index).click();
      await expect(counts.locator('.counts-window')).toHaveText(windowLabel);
      await expect(counts.getByTestId('tour-count')).toHaveText(count);
      await expect(counts.locator('.counts-label')).toHaveText(label);
    }
    await expect(counts).toContainText(`${formatCount(totals.campaigns)} campaigns`);
    const caption = (id: string): Locator => tour.locator(`.caption[data-node="${id}"]`);
    await expect(caption('candidates')).toHaveText(`${formatCount(totals.new_24h)} in 24 h`);
    await expect(caption('score')).toHaveText(`${formatCount(highByName)} high in 24 h`);
    await expect(caption('site')).toHaveText(`${formatCount(totals.candidates)} suspected`);
  });

  test('the tour follows one real suspected name, and links to it by id only', async ({ page }) => {
    const example = expectedExample();
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    const part = tour.getByTestId('tour-example');
    await expect(part.locator('.part-title')).toHaveText(
      `What happened to ${example.display_domain_name}`,
    );
    const facts = part.getByTestId('tour-fact');
    await expect(facts.first()).toContainText('First seen');
    await tour.getByTestId('tour-tab').nth(1).click();
    await expect(facts.first()).toContainText('Looks like');
    await expect(facts.first()).toContainText(example.brand_display_name);
    await tour.getByTestId('tour-tab').nth(3).click();
    await expect(facts.last()).toContainText('Second look');
    const link = part.getByTestId('tour-example-link');
    await expect(link).toHaveAttribute('href', `/candidates/${example.candidate_id}`);
    await link.click();
    await expect(page).toHaveURL(new RegExp(`/candidates/${example.candidate_id}$`));
    await expect(page.getByTestId('candidate-title')).toHaveText(example.display_domain_name);
  });

  test('pointing at or focusing a box says what it does and what it joins, and Escape closes it', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    const sandbox = nodeOf(page, 'sandbox');
    const diagram = tourOf(page).getByTestId('pipeline-diagram');
    const tip = tourOf(page).getByTestId('pipeline-tip');
    await sandbox.hover();
    await expect(tip).toBeVisible();
    await expect(tip).toContainText('Step 4, Check');
    await expect(tip).toContainText('Nothing is typed in.');
    await expect(tip.locator('.tip-flow')).toHaveText(
      /From\s*Capture queue\s*Feeds\s*Brand match, Details/,
    );
    await expect(tip.locator('.pr-chip')).toHaveText(['Chromium', 'Playwright', 'WireGuard VPN']);
    await expect(tip).toContainText('Click to open step 4');
    await expect(diagram).toHaveClass(/is-tracing/);
    await expect(diagram.locator('.node.is-near')).toHaveCount(4);
    await nodeOf(page, 'score').hover();
    await expect(tip).toContainText('Step 3, Score');
    await expect(tip.getByTestId('pipeline-tip-count')).toHaveText(/ high in 24 h$/);
    await page.mouse.move(2, 2);
    await expect(tip).toBeHidden();
    await sandbox.focus();
    await expect(tip).toBeVisible();
    await expect(sandbox).toHaveAttribute('aria-describedby', (await tip.getAttribute('id')) ?? '');
    await page.keyboard.press('Escape');
    await expect(tip).toBeHidden();
  });

  test('the accuracy card says how often the name score is right, in tens', async ({ page }) => {
    const high = demoModel.threshold_checks.find((check) => check.level === 'high');
    const tested = demoModel.split_row_counts.find((split) => split.split === 'test')?.rows;
    if (!high || tested === undefined) {
      throw new Error('the demo model has no high cut-off or test split');
    }
    const caught = Math.round(high.test_recall * 10);
    const caughtText = caught === 5 ? 'about half' : `about ${String(caught)} in 10`;
    const flagged = String(Math.round(high.test_precision * 10));
    await page.goto('/how-it-works');
    const accuracy = page.getByTestId('model-accuracy');
    await expect(accuracy.getByRole('heading', { level: 3 })).toHaveText(
      'Accuracy on held-out names',
    );
    await expect(accuracy.getByTestId('accuracy-lead')).toHaveText(
      `On ${formatExactCount(tested)} held-out names, ${flagged} in 10 high scores were phishing, and it caught ${caughtText} of all phishing.`,
    );
    await expect(accuracy.locator('app-dot-meter')).toHaveCount(2);
    await accuracy.getByTestId('accuracy-model-link').click();
    await expect(page).toHaveURL(/\/model$/);
  });

  test('the training card names the sources and opens their counts', async ({ page }) => {
    const fineTuning = demoReviews.fine_tuning;
    if (fineTuning === null) {
      throw new Error('the demo reviews have no fine-tuning');
    }
    const learned = fineTuning.reviewed_names - fineTuning.left_out_names;
    const real = fineTuning.real_lookalike_names;
    await page.goto('/how-it-works');
    const training = page.getByTestId('model-training');
    await expect(training.getByRole('heading', { level: 3 })).toHaveText('Training data');
    await expect(training.getByTestId('training-lead')).toContainText(
      `Then fine-tuned on ${formatExactCount(learned)} live names labelled from their stored evidence: ${formatExactCount(real)} real lookalikes and ${formatExactCount(learned - real)} false alarms.`,
    );
    const sources = training.getByTestId('training-sources');
    await expect(sources).toBeHidden();
    await training.getByText('Show sources', { exact: true }).click();
    await expect(sources).toBeVisible();
    const rows = sources.locator('tbody tr');
    await expect(rows).toHaveCount(demoModel.source_row_counts.length);
    for (const [index, row] of demoModel.source_row_counts.entries()) {
      await expect(rows.nth(index).locator('td')).toHaveText([
        row.phishing_rows_kept > 0 ? formatExactCount(row.phishing_rows_kept) : '—',
        row.legitimate_rows_kept > 0 ? formatExactCount(row.legitimate_rows_kept) : '—',
      ]);
    }
    await expect(
      training.getByTestId('training-fine-tuning').locator('tbody tr').first().locator('td'),
    ).toHaveText([formatExactCount(real), formatExactCount(learned - real)]);
    await expect(training.getByText('Hide sources', { exact: true })).toBeVisible();
  });

  test('the page ends with the fine print: suspected, never confirmed, and the data sources', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    await expect(page.getByRole('heading', { level: 2 })).toHaveText([
      'The pipeline in five steps',
      'The name model',
    ]);
    const finePrint = page.getByTestId('fine-print');
    await expect(finePrint.getByTestId('suspected-notice')).toContainText(
      'Every name here is suspected, never confirmed.',
    );
    await expect(finePrint.getByTestId('data-sources').getByRole('link').first()).toBeVisible();
  });
});

test.describe('on a phone', () => {
  test.use({ viewport: { width: 375, height: 812 }, reducedMotion: 'reduce' });

  test('the diagram reads top to bottom and pans to the step, and everything fits', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    const diagram = tour.getByTestId('pipeline-diagram');
    await expect(diagram).toHaveAttribute('data-layout', 'tall');
    await expect(tour.locator('.step-title')).toHaveText('1. Watch');
    const tabs = tour.getByTestId('tour-tab');
    expect(findOverlaps(await readBoxes(tabs))).toEqual([]);
    expect(await findOutside(tabs, tour)).toEqual([]);
    await expect(tour.getByTestId('tour-next')).toHaveText(/^\s*Spot\s*$/);

    const window = diagram.locator('.window');
    for (const index of [0, 3, 4]) {
      await tabs.nth(index).click();
      await expect(tour.locator('.step-title')).toHaveText(
        `${String(index + 1)}. ${VERBS[index] ?? ''}`,
      );
      const current = diagram.locator('[data-testid="pipeline-node"][data-state="current"]');
      expect(await findOutside(current, window), `step ${String(index + 1)}`).toEqual([]);
    }
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(375);
  });
});

test.describe('on a wide screen, with reduced motion', () => {
  test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });

  test('the step’s newly lit path, its boxes, the tab bar and the details card show at once', async ({
    page,
  }) => {
    await page.goto('/how-it-works');
    const tour = tourOf(page);
    await tour.getByTestId('tour-next').click();
    const newest = tour.locator('[data-testid="pipeline-lit-edge"].is-new').first();
    const seconds = async (
      marks: Locator,
      property: 'animationDuration' | 'transitionDuration',
    ): Promise<number> =>
      marks.evaluate(
        (element, name) =>
          Math.max(...getComputedStyle(element)[name].split(',').map(Number.parseFloat)),
        property,
      );
    await expect.poll(async () => seconds(newest, 'animationDuration')).toBeLessThan(0.001);
    await expect
      .poll(async () => seconds(nodeOf(page, 'filter'), 'animationDuration'))
      .toBeLessThan(0.001);
    await expect
      .poll(async () => seconds(tour.locator('.tab-indicator'), 'transitionDuration'))
      .toBeLessThan(0.001);
    await nodeOf(page, 'score').hover();
    const tip = tour.getByTestId('pipeline-tip');
    await expect(tip).toBeVisible();
    expect(await seconds(tip, 'animationDuration')).toBeLessThan(0.001);
    expect(await seconds(tip, 'transitionDuration')).toBeLessThan(0.001);
  });
});
