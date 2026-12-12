import { ASSESSMENT_ROUTES, ROUTES, THEME_STORAGE_KEY, expect, isPicked, test } from './fixtures';

const VIEWPORTS = [
  { width: 375, height: 812 },
  { width: 1440, height: 900 },
] as const;
const THEMES = ['light', 'dark'] as const;

for (const theme of THEMES) {
  for (const viewport of VIEWPORTS) {
    test.describe(`${viewport.width} px ${theme}`, () => {
      test.use({ viewport, colorScheme: theme, reducedMotion: 'reduce' });

      for (const route of [...ROUTES, ...ASSESSMENT_ROUTES].filter((each) => isPicked(each.name))) {
        test(route.name, async ({ page }) => {
          await page.addInitScript(
            ([key, mode]) => {
              localStorage.setItem(key, mode);
            },
            [THEME_STORAGE_KEY, theme] as const,
          );
          await page.goto(route.path);
          await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
          await page.waitForLoadState('networkidle');
          await expect(page.locator('html.app-dark')).toHaveCount(theme === 'dark' ? 1 : 0);

          const sidewaysOverflow = await page.evaluate(
            () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
          );
          expect(sidewaysOverflow, 'the page scrolls sideways').toBeLessThanOrEqual(0);

          await page.screenshot({
            path: `e2e/screenshots/${route.name}-${viewport.width}-${theme}.png`,
            fullPage: true,
            animations: 'disabled',
          });
        });
      }
    });
  }
}
