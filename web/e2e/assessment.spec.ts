import type { AssessmentOutcome } from '../src/app/shared/models/site-data.models';
import {
  candidateWithEveryDirection,
  candidateWithoutAssessmentReasons,
  expect,
  probablyLegitimateCandidate,
  test,
} from './fixtures';

const OUTCOME_LABELS: Readonly<Record<AssessmentOutcome, string>> = {
  phishing_signs: 'Signs of phishing',
  probably_legitimate: 'Probably legitimate',
  unclear: 'Unclear',
};

test('the detail page shows the assessment beside the score, with every reason', async ({
  page,
}) => {
  const candidate = probablyLegitimateCandidate;
  await page.goto(`/candidates/${candidate.candidate_id}`);
  const card = page.getByTestId('assessment');
  await expect(card.getByRole('heading', { name: 'Evidence' })).toBeVisible();
  await expect(card.getByTestId('assessment-badge')).toHaveText('Probably legitimate');
  const reasons = card.getByTestId('assessment-reasons').getByRole('listitem');
  await expect(reasons).toHaveCount(candidate.assessment.reasons.length);
  for (const [index, reason] of candidate.assessment.reasons.entries()) {
    const item = reasons.nth(index);
    await expect(item).toHaveAttribute('data-points-to', reason.points_to);
    await expect(item).toContainText(reason.detail);
    await expect(item.locator('i')).toHaveCount(1);
  }
  await expect(card.getByTestId('assessment-reasons').locator('a')).toHaveCount(0);
});

test('reasons list signs of phishing first, then of a legitimate site, then notes', async ({
  page,
}) => {
  await page.goto(`/candidates/${candidateWithEveryDirection.candidate_id}`);
  const items = page.getByTestId('assessment-reasons').getByRole('listitem');
  await expect(items).toHaveCount(candidateWithEveryDirection.assessment.reasons.length);
  const directions = await items.evaluateAll((elements) =>
    elements.map((element) => element.getAttribute('data-points-to')),
  );
  const order = ['phishing_signs', 'probably_legitimate', 'unclear'];
  expect(directions).toEqual(
    [...directions].sort((left, right) => order.indexOf(left ?? '') - order.indexOf(right ?? '')),
  );
  expect(new Set(directions).size).toBe(3);
  await expect(items.first()).toContainText('Sign of phishing:');
  await expect(items.last()).toContainText('Note:');
});

test('an assessment with no reasons says no rule found a sign either way', async ({ page }) => {
  await page.goto(`/candidates/${candidateWithoutAssessmentReasons.candidate_id}`);
  const card = page.getByTestId('assessment');
  await expect(card.getByTestId('assessment-badge')).toHaveText(
    OUTCOME_LABELS[candidateWithoutAssessmentReasons.assessment.outcome],
  );
  await expect(card.getByTestId('assessment-no-reasons')).toHaveText(
    'No rule found a sign either way',
  );
  await expect(card.getByTestId('assessment-reasons')).toHaveCount(0);
});
