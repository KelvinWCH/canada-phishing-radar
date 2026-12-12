import { countLabels } from '../src/app/candidates/model-shape-notice/model-shape-notice-view';
import { demoCandidates, demoModelInsights, expect, test } from './fixtures';

test('a candidate page says when the model saw almost no legitimate names shaped like it', async ({
  page,
}) => {
  const limit = demoModelInsights.test_split.legitimate_label_count_limit;
  const unusual = demoCandidates.find(
    (candidate) => countLabels(candidate.display_domain_name) > limit,
  );
  const usual = demoCandidates.find(
    (candidate) => countLabels(candidate.display_domain_name) <= limit,
  );
  if (!unusual || !usual) {
    throw new Error('The demo needs candidates on both sides of the label limit');
  }

  await page.goto(`/candidates/${unusual.candidate_id}`);
  await expect(page.getByTestId('shape-notice')).toContainText(
    'The model saw almost no legitimate names shaped like this',
  );

  await page.goto(`/candidates/${usual.candidate_id}`);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByTestId('shape-notice')).toHaveCount(0);
});

test('a leading www is left out of the count, as the model leaves it out', async ({ page }) => {
  const limit = demoModelInsights.test_split.legitimate_label_count_limit;
  const wwwName = demoCandidates.find(
    (candidate) =>
      candidate.display_domain_name.startsWith('www[.]') &&
      countLabels(candidate.display_domain_name) > limit,
  );
  if (!wwwName) {
    throw new Error('The demo needs a www name with more labels than the limit after the www');
  }
  const labelCount = countLabels(wwwName.display_domain_name);
  expect(wwwName.display_domain_name.split('[.]')).toHaveLength(labelCount + 1);

  await page.goto(`/candidates/${wwwName.candidate_id}`);
  await expect(page.getByTestId('shape-notice')).toContainText(
    `it has ${String(labelCount)} parts between dots not counting the www`,
  );
});
