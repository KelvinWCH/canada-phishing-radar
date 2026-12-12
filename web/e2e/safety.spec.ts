import type { Page } from '@playwright/test';
import { domainToASCII } from 'node:url';
import {
  LOCAL_ORIGIN,
  ROUTES,
  candidateWithExamples,
  candidateWithScreenshot,
  demoCandidateDetails,
  demoCandidates,
  demoLive,
  demoManifest,
  demoModelInsights,
  demoWarnings,
  expect,
  test,
} from './fixtures';
import {
  AUTHOR_PROFILE_URL,
  PROJECT_REPOSITORY_URL,
} from '../src/app/shared/constants/safe-link.constants';

const ALLOWED_EXTERNAL_URLS = new Set<string>([
  ...demoCandidates.flatMap((candidate) => candidate.page?.urlscan_result_url ?? []),
  ...demoCandidateDetails.flatMap((detail) =>
    (detail.visual_check?.brands ?? []).flatMap(
      (brand) => brand.reference_page?.urlscan_result_url ?? [],
    ),
  ),
  ...demoWarnings.flatMap((warning) => warning.url ?? []),
  ...demoManifest.sources.map((source) => source.url),
  PROJECT_REPOSITORY_URL,
  AUTHOR_PROFILE_URL,
]);

const EXAMPLE_NAMES = new Set(['example.com', 'example.net', 'example.org']);

function refang(text: string): string {
  return text.replaceAll('[.]', '.').replace(/^hxxp/i, 'http').toLowerCase();
}

function hostOf(defangedUrl: string): string {
  return (
    refang(defangedUrl)
      .replace(/^https?:\/\//, '')
      .split(/[/?#:]/)[0] ?? ''
  );
}

const SUSPECTED_SPELLINGS: readonly string[] = (() => {
  const defangedNames = [
    ...demoCandidates.map((candidate) => candidate.display_domain_name),
    ...demoCandidates.flatMap((candidate) => candidate.example_urls.map(hostOf)),
    ...demoWarnings.flatMap((warning) => warning.named_domain_names),
    ...demoLive.newest_sightings.map((sighting) => sighting.display_domain_name),
    ...demoCandidateDetails.flatMap((detail) =>
      (detail.name_variants ?? []).map((variant) => variant.display_domain_name),
    ),
    ...demoModelInsights.test_split.threshold_sample.map((name) => name.display_domain_name),
    ...demoModelInsights.test_split.calibration_bands.flatMap((band) => band.example_names),
  ];
  const spellings = new Set<string>();
  for (const name of defangedNames) {
    const plain = refang(name);
    if (EXAMPLE_NAMES.has(plain)) {
      continue;
    }
    spellings.add(name.toLowerCase());
    spellings.add(plain);
    const ascii = domainToASCII(plain);
    if (ascii !== '') {
      spellings.add(ascii);
    }
  }
  return [...spellings].filter((spelling) => spelling.includes('.'));
})();

interface FetchableAttribute {
  readonly tag: string;
  readonly name: string;
  readonly value: string;
}

async function readFetchableAttributes(page: Page): Promise<FetchableAttribute[]> {
  return page.evaluate(() => {
    const names = [
      'href',
      'src',
      'srcset',
      'action',
      'formaction',
      'poster',
      'data',
      'xlink:href',
      'ping',
      'background',
    ];
    const found: { tag: string; name: string; value: string }[] = [];
    const visit = (root: Document | ShadowRoot): void => {
      for (const element of Array.from(root.querySelectorAll('*'))) {
        for (const name of names) {
          const value = element.getAttribute(name);
          if (value !== null) {
            found.push({ tag: element.tagName.toLowerCase(), name, value });
          }
        }
        if (element.shadowRoot) {
          visit(element.shadowRoot);
        }
      }
    };
    visit(document);
    return found;
  });
}

async function expectNoSuspectedNameIsFetchable(page: Page): Promise<void> {
  const attributes = await readFetchableAttributes(page);
  const offending = attributes.filter((attribute) => {
    const value = attribute.value.toLowerCase();
    let decoded = value;
    try {
      decoded = decodeURIComponent(value);
    } catch {
      // A value that isn't valid percent-encoding is checked as it is.
    }
    return SUSPECTED_SPELLINGS.some(
      (spelling) => value.includes(spelling) || decoded.includes(spelling),
    );
  });
  expect(offending, 'attributes that carry a suspected name').toEqual([]);
}

async function expectOnlyAllowedOutsideLinks(page: Page): Promise<void> {
  const links = await page.locator('a[href]').evaluateAll((anchors) =>
    anchors.map((anchor) => ({
      href:
        anchor instanceof SVGAElement
          ? new URL(anchor.href.baseVal, document.baseURI).href
          : (anchor as HTMLAnchorElement).href,
      rel: anchor.getAttribute('rel') ?? '',
    })),
  );
  for (const link of links) {
    if (link.href.startsWith(`${LOCAL_ORIGIN}/`)) {
      continue;
    }
    expect(ALLOWED_EXTERNAL_URLS.has(link.href), `outside link ${link.href} is allowed`).toBe(true);
    expect(link.rel.split(/\s+/)).toEqual(expect.arrayContaining(['noopener', 'noreferrer']));
  }
  const imageSources = await page
    .locator('img')
    .evaluateAll((images) => images.map((image) => (image as HTMLImageElement).src));
  const allowedImagePrefixes = [
    `${LOCAL_ORIGIN}/site-data/screenshots/`,
    // The site's own brand logos, files with fixed names that ship with the build.
    `${LOCAL_ORIGIN}/brand-logos/`,
  ];
  for (const source of imageSources) {
    expect(
      allowedImagePrefixes.some((prefix) => source.startsWith(prefix)),
      `image ${source}`,
    ).toBe(true);
  }
}

for (const route of ROUTES) {
  test(`${route.name} keeps suspected names out of links and fetches`, async ({ page }) => {
    await page.goto(route.path);
    await expect(page.getByRole('heading', { level: 1, name: route.heading })).toBeVisible();
    await page.waitForLoadState('networkidle');
    await expectNoSuspectedNameIsFetchable(page);
    await expectOnlyAllowedOutsideLinks(page);
  });
}

test('the how-it-works tour keeps suspected names out of links, at every step', async ({
  page,
}) => {
  await page.goto('/how-it-works');
  const tabs = page.getByTestId('pipeline-tour').getByTestId('tour-tab');
  await expect(tabs).toHaveCount(5);
  for (const tab of await tabs.all()) {
    await tab.click();
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await expectNoSuspectedNameIsFetchable(page);
    await expectOnlyAllowedOutsideLinks(page);
  }
});

test('candidate pages keep suspected names out of links', async ({ page }) => {
  test.slow();
  const withPageFirst = [...demoCandidates].sort(
    (first, second) => Number(second.page !== null) - Number(first.page !== null),
  );
  for (const candidate of withPageFirst.slice(0, 30)) {
    await page.goto(`/candidates/${candidate.candidate_id}`);
    await expect(page.getByTestId('candidate-title')).toBeVisible();
    await expectNoSuspectedNameIsFetchable(page);
    await expectOnlyAllowedOutsideLinks(page);
  }
});

test('a screenshot comes only from our own site-data folder', async ({ page }) => {
  await page.goto(`/candidates/${candidateWithScreenshot.candidate_id}`);
  const image = page.locator('img').first();
  await expect(image).toBeVisible();
  await expect(image).toHaveAttribute('src', /^\/site-data\/screenshots\/[A-Za-z0-9_-]+\.png$/);
  await expect(image).toHaveAttribute('referrerpolicy', 'no-referrer');
});

test('the example URLs show as plain defanged text', async ({ page }) => {
  await page.goto(`/candidates/${candidateWithExamples.candidate_id}`);
  const exampleUrls = page.getByTestId('example-urls');
  await expect(exampleUrls).toContainText(candidateWithExamples.example_urls[0] ?? '');
  await expect(exampleUrls.locator('a')).toHaveCount(0);
});

test('the server sends the strict security headers', async ({ request }) => {
  const response = await request.get('/');
  const headers = response.headers();
  const policy = headers['content-security-policy'] ?? '';
  expect(policy).toContain("default-src 'self'");
  expect(policy).toContain("script-src 'self'");
  expect(policy).toContain("frame-ancestors 'none'");
  expect(policy).not.toContain('unsafe-eval');
  expect(headers['x-content-type-options']).toBe('nosniff');
  expect(headers['referrer-policy']).toBe('no-referrer');
  const body = await response.text();
  expect(body).toContain('http-equiv="Content-Security-Policy"');
});
