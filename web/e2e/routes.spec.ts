import { LOCAL_ORIGIN, ROUTES, demoCandidates, expect, test } from './fixtures';

for (const route of ROUTES) {
  test(`${route.name} renders`, async ({ page }) => {
    await page.goto(route.path);
    await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
    await expect(page.getByTestId('load-error')).toHaveCount(0);
    await expect(page.locator('main')).not.toContainText('confirmed phishing', {
      ignoreCase: true,
    });
  });
}

interface PageLook {
  readonly page: string;
  readonly scheme: string;
  readonly headingFont: string;
  readonly italicInHeadings: number;
}

test('the theme follows the system until the reader picks one, and headings stay plain in both', async ({
  page,
}) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.goto('/model');
  await expect(page.getByRole('heading', { level: 1, name: 'Model' })).toBeVisible();
  const readLook = (): Promise<PageLook> =>
    page.evaluate((): PageLook => {
      const heading = document.querySelector('h1');
      const italicInHeadings = [...document.querySelectorAll('h1, h2, h3, h4')].filter((element) =>
        [element, ...element.querySelectorAll('*')].some(
          (part) => getComputedStyle(part).fontStyle === 'italic',
        ),
      ).length;
      return {
        page: getComputedStyle(document.body).backgroundColor,
        scheme: getComputedStyle(document.documentElement).colorScheme,
        headingFont: heading ? getComputedStyle(heading).fontFamily : '',
        italicInHeadings,
      };
    });

  const dark = await readLook();
  expect(dark.page).toBe('rgb(10, 10, 10)');
  expect(dark.scheme).toBe('dark');
  expect(dark.headingFont).toContain('Jost');
  expect(dark.italicInHeadings).toBe(0);

  await page.getByRole('button', { name: 'Light theme' }).click();
  const light = await readLook();
  expect(light.page).toBe('rgb(250, 250, 250)');
  expect(light.scheme).toBe('light');
  expect(light.italicInHeadings).toBe(0);
  await expect(page.getByRole('button', { name: 'Dark theme' })).toBeVisible();
});

test('the header reaches every page', async ({ page }) => {
  await page.goto('/model');
  const navigation = page.getByRole('navigation', { name: 'Main' });
  await expect(navigation.getByRole('link')).toHaveText(['Home', 'How it works', 'Model']);
  for (const [label, heading] of [
    ['How it works', 'How it works'],
    ['Home', 'Suspected phishing domains'],
    ['Model', 'Model'],
  ] as const) {
    await navigation.getByRole('link', { name: label, exact: true }).click();
    await expect(
      page.getByRole('heading', { level: 1, name: heading, exact: true }),
    ).toBeAttached();
  }
});

test('About sits at the right of the header, just before the source code', async ({ page }) => {
  await page.goto('/');
  const about = page
    .getByRole('navigation', { name: 'About' })
    .getByRole('link', { name: 'About' });
  const credit = page.getByTestId('credit');
  const [aboutBox, creditBox] = await Promise.all([about.boundingBox(), credit.boundingBox()]);
  expect((aboutBox?.x ?? 0) + (aboutBox?.width ?? 0)).toBeLessThanOrEqual(creditBox?.x ?? 0);
  await about.click();
  await expect(page.getByRole('heading', { level: 1, name: 'About', exact: true })).toBeVisible();
  await expect(about).toHaveAttribute('aria-current', 'page');
});

test('the old System address leads to About, which shows the status', async ({ page }) => {
  await page.goto('/system');
  await expect(page).toHaveURL('/about');
  await expect(page.getByTestId('system-summary')).toBeVisible();
  await expect(page.getByTestId('job-row').first()).toBeVisible();
});

test('the header links to the source code and says who made it', async ({ page }) => {
  await page.goto('/');
  const credit = page.getByTestId('credit');
  await expect(credit.getByRole('link', { name: /Source code/ })).toBeVisible();
  await expect(credit.getByTestId('author')).toContainText('Kelvin C.');
});

test('the menu opens the navigation on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/');
  await page.getByTestId('menu-button').click();
  const menu = page.locator('.p-drawer.nav-drawer');
  await expect(menu).toBeVisible();
  await menu.getByRole('link', { name: 'Model', exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Model', exact: true })).toBeVisible();
  await expect(menu).toHaveCount(0);
});

test('a candidate page leads back home, to the map focused on its name', async ({ page }) => {
  const candidate = demoCandidates[0];
  if (!candidate) {
    throw new Error('the demo dataset has no candidates');
  }
  await page.goto(`/candidates/${candidate.candidate_id}`);
  await expect(page.getByTestId('candidate-title')).toHaveText(candidate.display_domain_name);
  await page.locator('main').getByRole('link', { name: 'Home', exact: true }).click();
  await expect(page).toHaveURL(`/?focus=${candidate.candidate_id}`);
});

test('an unknown candidate id shows a calm not-found state', async ({ page }) => {
  await page.goto('/candidates/000000000000');
  await expect(page.getByRole('heading', { name: 'Candidate not found' }).first()).toBeAttached();
  await expect(page.getByTestId('empty-state')).toBeVisible();
  await page.getByRole('link', { name: 'Back to home' }).click();
  await expect(page).toHaveURL('/');
});

test('an id that is not a candidate id is never looked up', async ({ page }) => {
  const requestedUrls: string[] = [];
  page.on('request', (request) => requestedUrls.push(request.url()));
  await page.goto('/candidates/not-a-candidate-id');
  await expect(page.getByTestId('empty-state')).toContainText('Candidate not found');
  expect(requestedUrls.filter((url) => url.includes('not-a-candidate-id'))).toEqual([
    `${LOCAL_ORIGIN}/candidates/not-a-candidate-id`,
  ]);
});

test('a domain name in a candidate address gets a plain 404 and loads nothing', async ({
  page,
  guard,
}) => {
  guard.expectedConsoleErrors.push(/status of 404/);
  const domainName = (demoCandidates[0]?.display_domain_name ?? '').replaceAll('[.]', '.');
  const requestedUrls: string[] = [];
  page.on('request', (request) => requestedUrls.push(request.url()));
  const response = await page.goto(`/candidates/${domainName}`);
  expect(response?.status()).toBe(404);
  expect(requestedUrls.filter((url) => url.includes('/site-data/'))).toEqual([]);
});

test('the retired pages lead to the map', async ({ page }) => {
  for (const path of [
    '/overview',
    '/candidates',
    '/brands',
    '/brands/polarpay',
    '/campaigns',
    '/campaigns/cmp-unknown',
  ]) {
    await page.goto(path);
    await expect(page, path).toHaveURL('/');
  }
  await expect(
    page.getByRole('heading', { level: 1, name: 'Suspected phishing domains' }),
  ).toBeAttached();
});

test('an unknown path shows page not found', async ({ page }) => {
  await page.goto('/no-such-page');
  await expect(page.getByTestId('empty-state')).toContainText('Page not found');
  await page.getByRole('link', { name: 'Back to home' }).click();
  await expect(page).toHaveURL('/');
});
