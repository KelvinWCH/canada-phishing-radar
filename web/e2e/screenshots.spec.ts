import { ASSESSMENT_ROUTES, ROUTES, expect, isPicked, test } from './fixtures';

const VIEWPORTS = [
  { width: 375, height: 812 },
  { width: 1440, height: 900 },
] as const;

for (const viewport of VIEWPORTS) {
  test.describe(`${viewport.width} px`, () => {
    test.use({ viewport, reducedMotion: 'reduce' });

    for (const route of [...ROUTES, ...ASSESSMENT_ROUTES].filter((each) => isPicked(each.name))) {
      test(route.name, async ({ page }) => {
        await page.goto(route.path);
        await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
        await page.waitForLoadState('networkidle');

        const sidewaysOverflow = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(sidewaysOverflow, 'the page scrolls sideways').toBeLessThanOrEqual(0);

        await page.screenshot({
          path: `e2e/screenshots/${route.name}-${viewport.width}.png`,
          fullPage: true,
          animations: 'disabled',
        });
      });
    }
  });
}
