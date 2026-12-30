import type { Locator, Page } from '@playwright/test';
import {
  DEMO_NOW,
  demoCampaigns,
  demoCandidates,
  demoManifest,
  demoSignalCandidates,
  expect,
  expectNetworkRevealed,
  test,
} from './fixtures';
import { SIGNAL_KIND_MEANINGS } from '../src/app/shared/constants/contract-labels.constants';

const SIGNAL_KINDS = [
  'certificate',
  'ip',
  'asn_day',
  'page_title',
  'page_hash',
  'registrar_pattern',
];
const BRAND_COUNT = new Set(demoCandidates.map((candidate) => candidate.brand_id)).size;

async function openRevealedMap(page: Page): Promise<Locator> {
  await page.goto('/?scope=all');
  await expectNetworkRevealed(page);
  const stage = page.getByTestId('network-graph');
  await stage.scrollIntoViewIfNeeded();
  return stage;
}

async function findReachableSignal(page: Page): Promise<Locator> {
  const signals = page.locator('[data-node-kind="signal"]');
  const index = await signals.evaluateAll((nodes) =>
    nodes.findIndex((node) => {
      const box = node.getBoundingClientRect();
      const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      return hit?.getAttribute('data-testid') === 'network-graph';
    }),
  );
  expect(index, 'a signal node the pointer can reach').toBeGreaterThanOrEqual(0);
  return signals.nth(index);
}

async function findBox(
  mark: Locator,
): Promise<{ x: number; y: number; right: number; bottom: number }> {
  return mark.evaluate((element) => {
    const box = element.getBoundingClientRect();
    return { x: box.x, y: box.y, right: box.right, bottom: box.bottom };
  });
}

test('a loading screen covers the map until every brand is on it', async ({ page }) => {
  let release = (): void => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route('**/graph.json', async (route) => {
    await held;
    await route.fallback();
  });
  await page.goto('/?scope=all');
  const loading = page.getByTestId('map-loading');
  await expect(loading).toBeVisible();
  await expect(loading).toContainText('Loading the map');
  await expect(page.getByTestId('network-hub-badge')).toHaveCount(0);
  const brandsAtOpening = page.evaluate(
    () =>
      new Promise<number>((resolve) => {
        const timer = setInterval(() => {
          if (document.querySelector('[data-testid="map-loading"]:not(.is-leaving)') === null) {
            clearInterval(timer);
            resolve(document.querySelectorAll('[data-testid="network-hub-badge"]').length);
          }
        }, 10);
      }),
  );
  release();
  expect(await brandsAtOpening).toBe(BRAND_COUNT);
  await expect(loading).toHaveCount(0);
  await expectNetworkRevealed(page);
});

for (const size of [
  { name: 'wide', width: 1440, height: 900 },
  { name: 'phone', width: 375, height: 812 },
]) {
  test(`every brand is named in full view on a ${size.name} screen`, async ({ page }) => {
    await page.setViewportSize({ width: size.width, height: size.height });
    await openRevealedMap(page);
    await expect(page.locator('[data-testid="network-hub-label"].is-crowded')).toHaveCount(0);
    const labels = page.getByTestId('network-hub-label');
    await expect(labels).toHaveCount(BRAND_COUNT);
    const panel = page.getByTestId('network-search');
    const panelRight = size.name === 'wide' ? (await findBox(panel)).right : 0;
    for (const label of await labels.all()) {
      const box = await findBox(label);
      expect(box.x).toBeGreaterThanOrEqual(panelRight);
      expect(box.right).toBeLessThanOrEqual(size.width);
    }
  });
}

test('the network draws a hub for each brand, every candidate and the shared signals', async ({
  page,
}) => {
  const stage = await openRevealedMap(page);
  await expect(stage.locator('[data-node-kind="candidate"]')).toHaveCount(demoCandidates.length);
  await expect(stage.locator('[data-node-kind="brand"]')).toHaveCount(BRAND_COUNT);
  await expect(page.getByTestId('network-hub-label')).toHaveCount(BRAND_COUNT);
  const kinds = await stage
    .locator('[data-node-kind="signal"]')
    .evaluateAll((nodes) => nodes.map((node) => node.getAttribute('data-kind') ?? ''));
  expect(kinds.length).toBeGreaterThan(0);
  for (const kind of kinds) {
    expect(SIGNAL_KINDS).toContain(kind);
  }
  await expect(stage.locator('a, [href], [src]')).toHaveCount(0);
});

test("a brand's label selects its hub and lists its highest scores", async ({ page }) => {
  await openRevealedMap(page);
  const label = page.locator('[data-testid="network-hub-label"]:not(.is-crowded)').first();
  await label.click();
  await expect(label).toHaveAttribute('aria-pressed', 'true');
  const readout = page.getByTestId('network-readout');
  await expect(readout.locator('a[href^="/brands"]')).toHaveCount(0);
  await expect(readout.getByRole('list', { name: 'Its highest scores' })).toBeVisible();
  await expect(page.locator('[data-node-kind="brand"][data-state="focus"]')).toHaveCount(1);
});

test('a dragged node follows the pointer', async ({ page }) => {
  const stage = await openRevealedMap(page);
  const stageBox = await stage.boundingBox();
  const node = await findReachableSignal(page);
  const before = await node.boundingBox();
  if (!stageBox || !before) {
    throw new Error('the stage or the node has no box');
  }
  const startX = before.x + before.width / 2;
  const startY = before.y + before.height / 2;
  const towardX = Math.sign(stageBox.x + stageBox.width / 2 - startX) || 1;
  const towardY = Math.sign(stageBox.y + stageBox.height / 2 - startY) || 1;
  await page.mouse.move(startX, startY);
  await page.mouse.down();
  await page.mouse.move(startX + towardX * 60, startY + towardY * 40, { steps: 6 });
  await expect
    .poll(async () => {
      const during = await node.boundingBox();
      return Math.hypot((during?.x ?? before.x) - before.x, (during?.y ?? before.y) - before.y);
    })
    .toBeGreaterThan(45);
  await page.mouse.up();
});

test('the zoom buttons and a double click zoom, and the whole network comes back', async ({
  page,
}) => {
  const stage = await openRevealedMap(page);
  const showAll = page.getByRole('button', { name: 'Show the whole network' });
  await expect(stage).toHaveAttribute('data-zoom', '1.00');
  await page.getByRole('button', { name: 'Zoom in' }).click();
  await expect(stage).toHaveAttribute('data-zoom', '1.60');
  await showAll.click();
  await expect(stage).toHaveAttribute('data-zoom', '1.00');

  const box = await stage.boundingBox();
  if (!box) {
    throw new Error('the stage has no box');
  }
  await page.mouse.dblclick(box.x + box.width / 2, box.y + box.height - 16);
  await expect(stage).toHaveAttribute('data-zoom', '2.00');
  await showAll.click();
  await expect(stage).toHaveAttribute('data-zoom', '1.00');
});

test('a candidate page opens the map on that name, filling the window above the band', async ({
  page,
}) => {
  const candidate = demoCandidates.find((record) => record.campaign_id !== null);
  if (!candidate) {
    throw new Error('the demo dataset has no candidate in a campaign');
  }
  await page.goto(`/candidates/${candidate.candidate_id}`);
  const opener = page.locator('main').getByRole('link', { name: 'Home', exact: true });
  await expect(opener).toHaveAttribute('href', `/?focus=${candidate.candidate_id}`);
  await opener.click();
  await expect(page).toHaveURL(`/?focus=${candidate.candidate_id}`);
  await expect(
    page.getByRole('heading', { level: 1, name: 'Suspected phishing domains' }),
  ).toBeAttached();

  const stage = page.getByTestId('network-graph');
  await expect(stage).toHaveCount(1);
  const box = await stage.boundingBox();
  const headerBox = await page.locator('header.site-header').boundingBox();
  const viewport = page.viewportSize();
  if (!box || !headerBox || !viewport) {
    throw new Error('the stage has no box');
  }
  expect(Math.round(box.x)).toBe(0);
  expect(Math.round(box.y)).toBe(Math.round(headerBox.y + headerBox.height));
  expect(Math.round(box.width)).toBe(viewport.width);
  expect(Math.round(box.y + box.height)).toBe(viewport.height);

  await expect(stage.locator(`[data-id="${candidate.candidate_id}"]`)).toHaveAttribute(
    'data-state',
    'focus',
  );
  const readout = page.getByTestId('network-readout');
  await expect(readout.getByTestId('suspected-text').first()).toHaveText(
    candidate.display_domain_name,
  );
  await expect(readout.getByRole('link', { name: /Full details/ })).toHaveAttribute(
    'href',
    `/candidates/${candidate.candidate_id}`,
  );

  const before = Number(await stage.getAttribute('data-zoom'));
  await page.mouse.move(box.x + box.width * 0.65, box.y + box.height / 2);
  await page.mouse.wheel(0, -240);
  await expect
    .poll(async () => Number(await stage.getAttribute('data-zoom')))
    .toBeGreaterThan(before);
});

test('the map searches the network, closes its panel and shows every name', async ({ page }) => {
  await page.goto('/');
  await expectNetworkRevealed(page);
  const stage = page.getByTestId('network-graph');
  const side = page.getByTestId('network-side');
  await expect(side.getByRole('button', { name: 'Signs of phishing' })).toHaveAttribute(
    'aria-pressed',
    'true',
  );
  await expect(stage.locator('[data-node-kind="candidate"]')).toHaveCount(
    demoSignalCandidates.length,
  );
  await expect(side.getByTestId('network-map-summary')).toContainText(
    `${demoSignalCandidates.length.toString()} of ${demoCandidates.length.toString()} names show signs of phishing.`,
  );

  const target = demoSignalCandidates.find(
    (candidate) =>
      candidate.campaign_id !== null &&
      demoCandidates.every(
        (other) =>
          other === candidate || !other.display_domain_name.includes(candidate.display_domain_name),
      ),
  );
  if (!target) {
    throw new Error('the demo dataset has no name to search for');
  }
  await side.getByTestId('network-search').fill(target.display_domain_name.replaceAll('[.]', '.'));
  const results = side.getByTestId('network-search-results').getByRole('button');
  await expect(results).toHaveCount(1);
  await expect(results.first()).toContainText(target.display_domain_name);
  await results.first().click();
  const readout = page.getByTestId('network-details').getByTestId('network-readout');
  await expect(readout.getByTestId('suspected-text').first()).toHaveText(
    target.display_domain_name,
  );
  await expect(stage.locator(`[data-id="${target.candidate_id}"]`)).toHaveAttribute(
    'data-state',
    'focus',
  );

  await page.mouse.move(1, 1);
  await page.keyboard.press('Escape');
  await expect(side.getByTestId('network-hint')).toBeVisible();
  await expect(side.getByTestId('network-summary')).toHaveCount(0);
  await expect(side.getByRole('list', { name: 'Most shared' })).toHaveCount(0);

  const toggle = side.getByTestId('network-panel-toggle');
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(side.getByTestId('network-search')).toBeHidden();
  await toggle.click();
  await expect(side.getByTestId('network-search')).toBeVisible();

  const everyName = side.getByRole('button', { name: 'All names' });
  await everyName.click();
  await expect(everyName).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL('/?scope=all');
  await expect(stage.locator('[data-node-kind="candidate"]')).toHaveCount(demoCandidates.length);
  await expect(side.getByTestId('network-map-summary')).toContainText(
    `All ${demoCandidates.length.toString()} names.`,
  );
  await side.getByRole('button', { name: 'Signs of phishing' }).click();
  await expect(page).toHaveURL('/');
  await expect(stage.locator('[data-node-kind="candidate"]')).toHaveCount(
    demoSignalCandidates.length,
  );
});

test('the map opens on a name without signs of phishing among every name', async ({ page }) => {
  const candidate = demoCandidates.find((record) => record.assessment.outcome !== 'phishing_signs');
  if (!candidate) {
    throw new Error('the demo dataset has no candidate without signs of phishing');
  }
  await page.goto(`/?focus=${candidate.candidate_id}`);
  await expectNetworkRevealed(page);
  const side = page.getByTestId('network-side');
  await expect(side.getByRole('button', { name: 'All names' })).toHaveAttribute(
    'aria-pressed',
    'true',
  );
  await expect(
    page.getByTestId('network-graph').locator(`[data-id="${candidate.candidate_id}"]`),
  ).toHaveAttribute('data-state', 'focus');

  await side.getByRole('button', { name: 'Signs of phishing' }).click();
  await expect(page).toHaveURL(`/?focus=${candidate.candidate_id}&scope=signal`);
  await expect(
    page.getByTestId('network-graph').locator('[data-node-kind="candidate"]'),
  ).toHaveCount(demoSignalCandidates.length);
});

test('on the map, hovering a node lights it but leaves the panel where it is', async ({ page }) => {
  await page.goto('/');
  await expectNetworkRevealed(page);
  const side = page.getByTestId('network-side');
  const before = await side.boundingBox();
  expect(before).not.toBeNull();
  const signal = await findReachableSignal(page);
  const box = await signal.boundingBox();
  if (!box) {
    throw new Error('the signal has no box');
  }
  const middle = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  await page.mouse.move(middle.x, middle.y);
  await expect(signal).toHaveAttribute('data-state', 'focus');
  await expect(side.getByTestId('network-hint')).toBeVisible();
  expect(await side.boundingBox()).toEqual(before);

  await page.mouse.click(middle.x, middle.y);
  const readout = page.getByTestId('network-readout');
  await expect(readout.getByRole('heading', { name: 'Shared signal' })).toBeVisible();
});

test("the map's tie table shows which of a selection's names share which signals", async ({
  page,
}) => {
  const campaign = demoCampaigns
    .filter((each) => each.shared_signals.length >= 2)
    .sort((first, second) => second.candidate_count - first.candidate_count)[0];
  const focusId = campaign?.candidate_ids[0];
  if (!campaign || focusId === undefined) {
    throw new Error('the demo dataset has no campaign tied by two signals');
  }
  await page.goto(`/?focus=${focusId}&scope=all`);
  await expectNetworkRevealed(page);
  const stage = page.getByTestId('network-graph');
  const details = page.getByTestId('network-details');
  const ties = details.getByTestId('tie-panel');
  const focused = stage.locator('[data-testid="network-node"][data-state="focus"]');
  await expect(ties).toBeVisible();
  await expect(ties.getByRole('heading', { level: 3 }).first()).toHaveText(
    /^Tied to \d+ other names?$/,
  );
  await expect(ties).toContainText(/\d+ shared signals tie them/);
  const lit = stage.locator('[data-testid="network-node"][data-state]');
  await expect
    .poll(async () => {
      const [sideBox, detailsBox] = await Promise.all([
        page.getByTestId('network-side').boundingBox(),
        details.boundingBox(),
      ]);
      const middles = await lit.evaluateAll((nodes) =>
        nodes.map((node) => {
          const box = node.getBoundingClientRect();
          return box.x + box.width / 2;
        }),
      );
      return (
        sideBox !== null &&
        detailsBox !== null &&
        middles.length > 1 &&
        middles.every((x) => x > sideBox.x + sideBox.width && x < detailsBox.x)
      );
    })
    .toBe(true);
  const rows = ties.getByTestId('tie-row');
  expect(await rows.count()).toBeGreaterThan(1);
  expect(await rows.count()).toBeLessThanOrEqual(campaign.candidate_count);
  await expect(ties.locator('a, [href], [src]')).toHaveCount(0);
  await expect(rows.first().getByTestId('suspected-text')).toBeVisible();
  await expect(ties.locator('button[aria-current="true"]')).toHaveCount(1);

  const firstSignal = ties.getByTestId('tie-signals').getByRole('button').first();
  await firstSignal.click();
  await expect(firstSignal).toHaveAttribute('aria-current', 'true');
  await expect(focused).toHaveAttribute('data-node-kind', 'signal');
  await expect(ties).toBeVisible();
  await expect(ties.getByRole('heading', { level: 3 }).first()).toHaveText(
    /^Tied to \d+ other names?$/,
  );

  const readout = details.getByTestId('network-readout');
  await expect(readout.getByRole('heading', { name: 'Shared signal' })).toBeVisible();
  const meanings = Object.values(SIGNAL_KIND_MEANINGS);
  const meaning = (await readout.locator('.meaning').innerText()).trim();
  expect(meanings).toContain(meaning);
  await expect(page.getByTestId('network-side')).not.toContainText('…');
  await expect(details).not.toContainText('…');

  const secondName = rows.nth(1).getByRole('button');
  await secondName.click();
  await expect(secondName).toHaveAttribute('aria-current', 'true');
  await expect(focused).toHaveAttribute('data-node-kind', 'candidate');
  await expect(readout.getByTestId('network-open-record')).toBeVisible();

  await details.getByTestId('network-details-close').click();
  await expect(details).toHaveCount(0);
  await expect(page.getByTestId('network-hint')).toBeVisible();
  const focus = demoCandidates.find((candidate) => candidate.candidate_id === focusId);
  if (!focus) {
    throw new Error('the campaign names a candidate the dataset lacks');
  }
  await page.getByTestId('network-search').fill(focus.display_domain_name.replaceAll('[.]', '.'));
  await page
    .getByTestId('network-search-results')
    .getByRole('button')
    .filter({ hasText: focus.display_domain_name })
    .first()
    .click();
  await expect(page.getByTestId('network-details').getByTestId('tie-panel')).toBeVisible();
});

test('the old map address still opens the map, on the same name', async ({ page }) => {
  const candidate = demoCandidates.find((record) => record.campaign_id !== null);
  if (!candidate) {
    throw new Error('the demo dataset has no candidate in a campaign');
  }
  await page.goto(`/network?focus=${candidate.candidate_id}`);
  await expect(page).toHaveURL(`/?focus=${candidate.candidate_id}`);
  await expect(
    page.getByTestId('network-graph').locator(`[data-id="${candidate.candidate_id}"]`),
  ).toHaveAttribute('data-state', 'focus');
});

test('a malformed name in the map address is ignored', async ({ page }) => {
  await page.goto('/?focus=login.example.test&scope=everything');
  await expectNetworkRevealed(page);
  await expect(page.getByTestId('network-hint')).toBeVisible();
  await expect(page.getByTestId('network-graph')).toHaveAttribute('data-zoom', '1.00');
  await expect(page.getByRole('button', { name: 'Signs of phishing' })).toHaveAttribute(
    'aria-pressed',
    'true',
  );
});

test('the map fills the screen, and leaves it', async ({ page }) => {
  await page.goto('/');
  const button = page.getByTestId('network-fullscreen');
  await button.click();
  await expect
    .poll(() => page.evaluate(() => document.fullscreenElement?.localName ?? null))
    .toBe('app-network-graph');
  await expect(button).toHaveAttribute('aria-label', 'Leave full screen');
  await button.click();
  await expect.poll(() => page.evaluate(() => document.fullscreenElement === null)).toBe(true);
  await expect(button).toHaveAttribute('aria-label', 'Full screen');
});

test("on a phone the map's panel is a sheet along the bottom, closed at first", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/');
  const side = page.getByTestId('network-side');
  const toggle = side.getByTestId('network-panel-toggle');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  const box = await side.boundingBox();
  const viewport = page.viewportSize();
  if (!box || !viewport) {
    throw new Error('the panel has no box');
  }
  expect(Math.round(box.x)).toBe(0);
  expect(Math.round(box.width)).toBe(375);
  expect(Math.round(box.y + box.height)).toBe(viewport.height);
  await toggle.click();
  await expect(side.getByTestId('network-search')).toBeVisible();
});

test('the replay runs through the calendar and can be scrubbed', async ({ page }) => {
  await openRevealedMap(page);
  await page.getByTestId('network-replay').click();
  const bar = page.getByTestId('network-replay-bar');
  await expect(bar).toBeVisible();
  await bar.getByRole('button', { name: 'Pause the replay' }).click();
  await expect(bar.getByRole('button', { name: 'Play the replay' })).toBeVisible();
  await page.getByTestId('network-scrubber').evaluate((input) => {
    if (input instanceof HTMLInputElement) {
      input.value = '0';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
  });
  await expect(page.getByTestId('network-replay-count')).toHaveText(
    new RegExp(`^\\d+ of ${demoCandidates.length.toString()}$`),
  );
  const shownAtStart = await page.locator('[data-node-kind="candidate"]').count();
  expect(shownAtStart).toBeLessThan(demoCandidates.length);

  await bar.getByRole('button', { name: 'Close the replay' }).click();
  await expect(bar).toBeHidden();
  await expect(page.locator('[data-node-kind="candidate"]')).toHaveCount(demoCandidates.length);
});

test('a name published while the map is open arrives in the network', async ({ page }) => {
  await openRevealedMap(page);
  const template = demoCandidates[0];
  if (!template) {
    throw new Error('the demo dataset has no candidates');
  }
  const newer = new Date(DEMO_NOW.getTime() + 60_000).toISOString().replace('.000Z', 'Z');
  const arrival = {
    ...template,
    candidate_id: 'feedfacecafe',
    display_domain_name: 'arrival-check[.]example',
    first_seen_at: newer,
    last_seen_at: newer,
    campaign_id: null,
  };
  const published = (await (await page.request.get('/site-data/candidates.json')).json()) as {
    readonly candidates: readonly unknown[];
  };
  await page.route('**/site-data/manifest.json', (route) =>
    route.fulfill({ json: { ...demoManifest, generated_at: newer } }),
  );
  await page.route('**/site-data/candidates.json', (route) =>
    route.fulfill({ json: { ...published, candidates: [...published.candidates, arrival] } }),
  );
  await page.evaluate(() => {
    document.dispatchEvent(new Event('visibilitychange'));
  });

  await expect(page.getByTestId('network-arrivals')).toHaveText('+1 new');
  await expect(page.locator('[data-node-kind="candidate"]')).toHaveCount(demoCandidates.length + 1);
  await expect(page.locator('[data-id="feedfacecafe"]')).toHaveAttribute('data-arrival', '');
});

test('a big map draws tied names as numbered groups that open and close', async ({ page }) => {
  const template = demoCandidates.find((candidate) => candidate.campaign_id === null);
  if (!template) {
    throw new Error('the demo dataset has no candidate outside a campaign');
  }
  const seenAt = new Date(DEMO_NOW.getTime() - 60 * 60_000).toISOString().replace('.000Z', 'Z');
  const siblings = Array.from({ length: 60 }, (_, index) => ({
    ...template,
    candidate_id: `feedface${index.toString().padStart(4, '0')}`,
    display_domain_name: `group-check-${index.toString()}[.]one-site[.]example`,
    registrable_domain_name: 'one-site[.]example',
    first_seen_at: seenAt,
    last_seen_at: seenAt,
  }));
  const published = (await (await page.request.get('/site-data/candidates.json')).json()) as {
    readonly candidates: readonly unknown[];
  };
  await page.route('**/site-data/candidates.json', (route) =>
    route.fulfill({ json: { ...published, candidates: [...published.candidates, ...siblings] } }),
  );
  const stage = await openRevealedMap(page);
  const total = demoCandidates.length + siblings.length;
  const names = stage.locator('[data-node-kind="candidate"]');
  const sibling = stage.locator('[data-id="feedface0007"]');
  const group = stage.locator('[data-id^="bundle:feedface"]');
  await expect(page.getByTestId('network-map-summary')).toContainText(
    `All ${total.toString()} names.`,
  );
  await expect(page.getByTestId('legend-bundle')).toBeVisible();
  await expect(group).toHaveCount(1);
  await expect(sibling).toHaveCount(0);
  const drawnAtRest = await names.count();
  expect(drawnAtRest).toBeLessThan(total / 2);

  await page.getByTestId('network-search').fill('group-check-7.one-site');
  await page.getByTestId('network-search-results').getByRole('button').first().click();
  await expect(sibling).toHaveAttribute('data-state', 'focus');
  await expect(group).toHaveCount(0);
  await expect(names).toHaveCount(drawnAtRest + siblings.length);

  await page.mouse.move(1, 1);
  await stage.focus();
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('network-details')).toHaveCount(0);
  await expect(sibling).toHaveCount(1);
  await page.keyboard.press('Escape');
  await expect(group).toHaveCount(1);
  await expect(names).toHaveCount(drawnAtRest);

  await page.goto('/?focus=feedface0007&scope=all');
  await expectNetworkRevealed(page);
  await expect(sibling).toHaveAttribute('data-state', 'focus');
  await expect(
    page.getByTestId('network-details').getByTestId('suspected-text').first(),
  ).toHaveText('group-check-7[.]one-site[.]example');
});
