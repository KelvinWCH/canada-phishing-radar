import type { Page } from '@playwright/test';
import type {
  CandidateRecord,
  RiskLevel,
  ScoreSignalRecord,
} from '../src/app/shared/models/site-data.models';
import {
  formatExactCount,
  formatScore,
  formatScoreChange,
} from '../src/app/shared/formats/number-format';
import {
  demoCandidates,
  demoCombinedScore,
  demoModel,
  demoOverview,
  expect,
  test,
} from './fixtures';
import {
  RISK_LEVEL_LABELS,
  SCORE_SIGNAL_KIND_LABELS,
} from '../src/app/shared/constants/contract-labels.constants';

const COMBINED_SCORE_FILE_NAME = 'combined-score.json';
const RISK_LEVELS: readonly RiskLevel[] = ['high', 'medium', 'low'];
const SHOWN_CHANGE = 0.005;

function firstCandidate(predicate: (candidate: CandidateRecord) => boolean): CandidateRecord {
  const candidate = demoCandidates.find(predicate);
  if (!candidate) {
    throw new Error('The demo dataset has no candidate for this test');
  }
  return candidate;
}

function signalsOf(candidate: CandidateRecord): readonly ScoreSignalRecord[] {
  return candidate.combined_score?.signals ?? [];
}

function nameScoreOf(candidate: CandidateRecord): number {
  return candidate.combined_score?.name_score ?? candidate.risk_score;
}

function logistic(logOdds: number): number {
  return 1 / (1 + Math.exp(-logOdds));
}

function heldStartOf(candidate: CandidateRecord): number {
  return logistic(candidate.combined_score?.start_log_odds ?? 0);
}

function changesOf(candidate: CandidateRecord): number[] {
  const signals = signalsOf(candidate);
  const changes: number[] = [];
  let logOdds = candidate.combined_score?.start_log_odds ?? 0;
  let current = logistic(logOdds);
  for (const [index, signal] of signals.entries()) {
    logOdds += signal.push;
    const next = index === signals.length - 1 ? candidate.risk_score : logistic(logOdds);
    changes.push(next - current);
    current = next;
  }
  return changes;
}

const movedBothWays = firstCandidate(
  (candidate) =>
    signalsOf(candidate).some((signal) => signal.push > 0) &&
    signalsOf(candidate).some((signal) => signal.push < 0),
);
const unmoved = firstCandidate(
  (candidate) =>
    signalsOf(candidate).length === 0 &&
    Math.abs(candidate.risk_score - nameScoreOf(candidate)) < SHOWN_CHANGE,
);
const heldByLimit = firstCandidate(
  (candidate) =>
    signalsOf(candidate).length === 0 &&
    Math.abs(candidate.risk_score - nameScoreOf(candidate)) >= SHOWN_CHANGE,
);

async function openCandidate(page: Page, candidate: CandidateRecord): Promise<void> {
  await page.goto(`/candidates/${candidate.candidate_id}`);
  await expect(page.getByTestId('candidate-title')).toHaveText(candidate.display_domain_name);
}

async function publishWithoutCombinedScore(page: Page): Promise<void> {
  await page.route('**/site-data/manifest.json', async (route) => {
    const response = await route.fetch();
    const manifest = (await response.json()) as { files: string[] };
    await route.fulfill({
      response,
      json: {
        ...manifest,
        files: manifest.files.filter((file) => file !== COMBINED_SCORE_FILE_NAME),
      },
    });
  });
  await page.route('**/site-data/candidates.json', async (route) => {
    const response = await route.fetch();
    const file = (await response.json()) as { candidates: Record<string, unknown>[] };
    await route.fulfill({
      response,
      json: {
        ...file,
        candidates: file.candidates.map((candidate) =>
          Object.fromEntries(Object.entries(candidate).filter(([key]) => key !== 'combined_score')),
        ),
      },
    });
  });
}

test.describe('what moved it', () => {
  test('walks from the name score through each fact to the published score', async ({ page }) => {
    const candidate = movedBothWays;
    const signals = signalsOf(candidate);
    const isLimitShown = Math.abs(heldStartOf(candidate) - nameScoreOf(candidate)) >= SHOWN_CHANGE;
    await openCandidate(page, candidate);

    const meter = page.getByTestId('score-meter');
    await expect(meter.locator('.score')).toHaveText(formatScore(candidate.risk_score));
    await expect(meter.getByTestId('risk-badge')).toContainText(
      RISK_LEVEL_LABELS[candidate.risk_level],
    );
    await expect(meter.locator('.threshold-label')).toHaveText([
      `Medium ${formatScore(demoCombinedScore.thresholds.medium)}`,
      `High ${formatScore(demoCombinedScore.thresholds.high)}`,
    ]);

    await expect(
      page.getByRole('heading', { level: 3, name: 'Facts beyond the name' }),
    ).toBeVisible();
    const steps = page.getByTestId('score-step');
    await expect(steps).toHaveCount(signals.length + (isLimitShown ? 3 : 2));
    await expect(steps.first()).toHaveAttribute('data-kind', 'name_score');
    await expect(steps.first().locator('.label')).toHaveText('Name score');
    await expect(steps.first().locator('.value')).toHaveText(formatScore(nameScoreOf(candidate)));
    await expect(steps.last()).toHaveAttribute('data-kind', 'score');
    await expect(steps.last().locator('.label')).toHaveText('Score');
    await expect(steps.last().locator('.value')).toHaveText(formatScore(candidate.risk_score));

    const facts = page.locator('[data-testid="score-step"][data-kind="signal"]');
    await expect(facts).toHaveCount(signals.length);
    const changes = changesOf(candidate);
    for (const [index, signal] of signals.entries()) {
      const fact = facts.nth(index);
      await expect(fact).toHaveAttribute('data-direction', signal.push > 0 ? 'raises' : 'lowers');
      await expect(fact.locator('.label')).toHaveText(SCORE_SIGNAL_KIND_LABELS[signal.kind]);
      await expect(fact.locator('.detail')).toHaveText(signal.detail);
      await expect(fact.locator('.value')).toContainText(formatScoreChange(changes[index] ?? 0));
      await expect(fact.locator('i')).toHaveCount(1);
    }
    await expect(page.getByTestId('score-steps-none')).toHaveCount(0);
    await expect(page.getByTestId('score-steps').locator('a, [href]')).toHaveCount(0);
  });

  test('says so when no fact beyond the name moved the score', async ({ page }) => {
    await openCandidate(page, unmoved);
    await expect(page.getByTestId('score-step')).toHaveCount(2);
    await expect(page.getByTestId('score-steps-none')).toHaveText(
      'No fact beyond the name moved it.',
    );
  });

  test('shows the limit on the name when that alone moved the score', async ({ page }) => {
    await openCandidate(page, heldByLimit);
    const steps = page.getByTestId('score-step');
    await expect(steps).toHaveCount(3);
    await expect(steps.nth(1)).toHaveAttribute('data-kind', 'name_limit');
    await expect(steps.nth(1)).toContainText(/(Floor|Ceiling) for a name alone/);
    await expect(steps.last()).toContainText(formatScore(heldByLimit.risk_score));
    await expect(page.getByTestId('score-steps-none')).toHaveCount(0);
  });
});

test.describe('the score on the site', () => {
  test('says adjustments are fixed steps set by hand, and lists the levels with the latest counts', async ({
    page,
  }) => {
    await page.goto('/model');
    await expect(page.getByTestId('facts-step')).toContainText('a fixed step, set by hand');

    const levels = page.getByTestId('site-levels');
    const { high, medium } = demoCombinedScore.thresholds;
    await expect(levels).toContainText(`${formatScore(high)} and up`);
    await expect(levels).toContainText(`${formatScore(medium)} to ${formatScore(high)}`);
    await expect(levels.getByTestId('site-level-count')).toHaveText(
      RISK_LEVELS.map((level) => formatExactCount(demoOverview.totals[level])),
    );
  });
});

test.describe('without combined-score.json', () => {
  test('the Model page shows the model’s own levels with the latest counts', async ({ page }) => {
    await publishWithoutCombinedScore(page);
    await page.goto('/model');
    const levels = page.getByTestId('site-levels');
    await expect(levels).toContainText(`${formatScore(demoModel.thresholds.high)} and up`);
    await expect(levels.getByTestId('site-level-count')).toHaveText(
      RISK_LEVELS.map((level) => formatExactCount(demoOverview.totals[level])),
    );
    await expect(page.getByTestId('facts-step')).toContainText('No score adjustment moves it');
    await expect(page.getByTestId('score-example')).toHaveCount(0);
    await expect(page.getByTestId('load-error')).toHaveCount(0);
  });

  test('a candidate page reads as before: the score under the model’s cut-offs', async ({
    page,
  }) => {
    await publishWithoutCombinedScore(page);
    await openCandidate(page, movedBothWays);
    await expect(page.getByTestId('score-steps')).toHaveCount(0);
    await expect(
      page.getByRole('heading', { level: 3, name: 'How the model scored it' }),
    ).toBeVisible();
    await expect(page.getByTestId('score-meter').locator('.threshold-label')).toHaveText([
      `Medium ${formatScore(demoModel.thresholds.medium)}`,
      `High ${formatScore(demoModel.thresholds.high)}`,
    ]);
    await expect(page.getByTestId('load-error')).toHaveCount(0);
  });
});

test.describe('with an invalid combined-score.json', () => {
  test.beforeEach(async ({ page }) => {
    await page.route(`**/site-data/${COMBINED_SCORE_FILE_NAME}`, async (route) => {
      await route.fulfill({ json: { schema_version: 1, thresholds: 'not thresholds' } });
    });
  });

  test('a candidate page keeps its steps and marks no cut-off', async ({ page }) => {
    await openCandidate(page, movedBothWays);
    await expect(page.getByTestId('score-step').first()).toBeVisible();
    await expect(page.getByTestId('score-meter').locator('.threshold-label')).toHaveCount(0);
    await expect(page.getByTestId('load-error')).toHaveCount(0);
  });

  test('the Model page leaves the adjustments out and says the cut-offs can’t be read', async ({
    page,
  }) => {
    await page.goto('/model');
    await expect(page.getByTestId('score-example')).toHaveCount(0);
    await expect(page.getByTestId('site-scores-unavailable')).toContainText(
      'The adjustments and the cut-offs can’t be read right now.',
    );
    await expect(page.getByTestId('site-level-count')).toHaveCount(0);
    await expect(page.getByTestId('model-features')).toBeVisible();
    await expect(page.getByTestId('load-error')).toHaveCount(0);
  });
});
