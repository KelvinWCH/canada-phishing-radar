import { ROUTES, expect, test } from './fixtures';

test.beforeEach(async ({ page }) => {
  await page.route('**/site-data/manifest.json', async (route) => {
    const response = await route.fetch();
    const manifest = (await response.json()) as { files: string[] };
    await route.fulfill({
      response,
      json: { ...manifest, files: manifest.files.filter((file) => file !== 'model.json') },
    });
  });
  await page.route('**/site-data/model.json', async (route) => {
    await route.fulfill({ status: 404, body: 'Not found' });
  });
});

test('the model page says the model is not trained yet', async ({ page }) => {
  await page.goto('/model');
  await expect(page.getByRole('heading', { level: 1, name: 'Model', exact: true })).toBeVisible();
  await expect(page.getByTestId('empty-state')).toContainText('Model not trained yet');
  await expect(page.getByTestId('load-error')).toHaveCount(0);
});

test('How it works says the model is not trained yet, and the tour carries on', async ({
  page,
}) => {
  await page.goto('/how-it-works');
  await expect(page.getByTestId('model-accuracy')).toContainText('The model is not trained yet.');
  await expect(page.getByTestId('model-training')).toContainText('The model is not trained yet.');
  await expect(page.getByTestId('pipeline-tour').getByTestId('tour-tab')).toHaveCount(5);
});

for (const route of ROUTES.filter((item) => item.name !== 'model')) {
  test(`${route.name} still renders without a model`, async ({ page }) => {
    const modelRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().endsWith('/site-data/model.json')) {
        modelRequests.push(request.url());
      }
    });
    await page.goto(route.path);
    await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
    await page.waitForLoadState('networkidle');
    await expect(page.getByTestId('load-error')).toHaveCount(0);
    expect(modelRequests, 'model.json is only fetched when the manifest lists it').toEqual([]);
  });
}
