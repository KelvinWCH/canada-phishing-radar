import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import {
  ASSESSMENT_ROUTES,
  ROUTES,
  THEME_STORAGE_KEY,
  demoCampaigns,
  expect,
  isPicked,
  test,
} from './fixtures';

const THEMES = ['dark', 'light'] as const;
const BLOCKING_IMPACTS = new Set(['serious', 'critical']);

async function useTheme(page: Page, theme: (typeof THEMES)[number]): Promise<void> {
  await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
  await page.addInitScript(
    ([key, mode]) => {
      localStorage.setItem(key, mode);
    },
    [THEME_STORAGE_KEY, theme] as const,
  );
}

async function findBlockingIssues(page: Page): Promise<string[]> {
  await page.waitForFunction(() =>
    document
      .getAnimations()
      .every(
        (animation) =>
          animation.playState !== 'running' ||
          animation.effect?.getComputedTiming().iterations === Infinity,
      ),
  );
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'])
    .analyze();
  return results.violations
    .filter((violation) => BLOCKING_IMPACTS.has(violation.impact ?? ''))
    .map(
      (violation) =>
        `${violation.id} (${violation.impact ?? 'unknown'}): ${violation.nodes
          .slice(0, 5)
          .map((node) => node.target.join(' '))
          .join(' | ')}`,
    );
}

for (const theme of THEMES) {
  test.describe(`${theme} theme`, () => {
    for (const route of [...ROUTES, ...ASSESSMENT_ROUTES].filter((each) => isPicked(each.name))) {
      test(`${route.name} has no serious accessibility issues`, async ({ page }) => {
        await useTheme(page, theme);
        await page.goto(route.path);
        await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
        await page.waitForLoadState('networkidle');
        expect(await findBlockingIssues(page)).toEqual([]);
      });
    }

    test("the map's panel and tie table have no serious accessibility issues", async ({ page }) => {
      test.skip(!isPicked('network'), 'not a picked route');
      const campaign = demoCampaigns.find((each) => each.shared_signals.length >= 2);
      await useTheme(page, theme);
      await page.goto(`/?focus=${campaign?.candidate_ids[0] ?? ''}&scope=all`);
      const ties = page.getByTestId('network-details');
      await expect(ties).toBeVisible();
      await ties.getByTestId('tie-signals').getByRole('button').first().click();
      await expect(page.getByTestId('network-readout').locator('.meaning')).toBeVisible();
      expect(await findBlockingIssues(page)).toEqual([]);
    });

    test('the phone menu has no serious accessibility issues', async ({ page }) => {
      test.skip(!isPicked('shell'), 'not a picked route');
      await useTheme(page, theme);
      await page.setViewportSize({ width: 375, height: 812 });
      await page.goto('/');
      await page.getByTestId('menu-button').click();
      await expect(page.locator('.p-drawer.nav-drawer')).toBeVisible();
      expect(await findBlockingIssues(page)).toEqual([]);
    });
  });
}
