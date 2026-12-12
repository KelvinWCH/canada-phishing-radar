import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page } from '@playwright/test';
import type {
  CandidateDetailRecord,
  CandidateRecord,
  VisualCheckRecord,
} from '../src/app/shared/models/site-data.models';
import { candidateDetailsFileName } from '../src/app/shared/formats/candidate-id';
import { formatScore } from '../src/app/shared/formats/number-format';
import { formatSimilarity } from '../src/app/shared/views/visual-check-view';
import { isSharingFact } from '../src/app/shared/views/shared-evidence';
import { SHARED_FACTS } from '../src/app/shared/constants/shared-evidence.constants';
import {
  THEME_STORAGE_KEY,
  demoCampaigns,
  demoCandidateDetails,
  demoCandidateDetailsFileNames,
  demoCandidates,
  demoCandidatesWhere,
  expect,
  test,
} from './fixtures';
import { WATERFALL_AXIS_TICKS } from '../src/app/shared/constants/score-waterfall-view.constants';
import {
  DEFAULT_PAGE_KIND_LABELS,
  PAGE_CODE_SIGNS,
  PAGE_CODE_SIGN_LABELS,
  PAGE_DESTINATION_KIND_LABELS,
  SITE_BUILDER_KIND_LABELS,
  SITE_BUILDER_LABELS,
} from '../src/app/shared/constants/contract-labels.constants';

const DETAILS_FILE_REQUEST = /\/site-data\/candidate-details-[a-p]\.json$/u;
const SCORE_TOLERANCE = 0.0005;
const BLOCKING_IMPACTS = new Set(['serious', 'critical']);

const detailById = new Map(demoCandidateDetails.map((detail) => [detail.candidate_id, detail]));

function findDetail(candidate: CandidateRecord): CandidateDetailRecord | undefined {
  return detailById.get(candidate.candidate_id);
}

function readDetail(candidate: CandidateRecord): CandidateDetailRecord {
  const detail = findDetail(candidate);
  if (!detail) {
    throw new Error(`The demo details file has no entry for ${candidate.candidate_id}`);
  }
  return detail;
}

function nameScoreOf(candidate: CandidateRecord): number {
  return candidate.combined_score?.name_score ?? candidate.risk_score;
}

function hasUsableBreakdown(candidate: CandidateRecord): boolean {
  const breakdown = findDetail(candidate)?.score_breakdown ?? null;
  return (
    breakdown !== null && Math.abs(breakdown.score - nameScoreOf(candidate)) <= SCORE_TOLERANCE
  );
}

function firstCandidate(predicate: (candidate: CandidateRecord) => boolean): CandidateRecord {
  const candidate = demoCandidates.find(predicate);
  if (!candidate) {
    throw new Error('The demo dataset has no candidate for this test');
  }
  return candidate;
}

const typoCandidate = firstCandidate(
  (candidate) =>
    candidate.match_kind === 'typo' &&
    hasUsableBreakdown(candidate) &&
    (findDetail(candidate)?.name_variants?.length ?? 0) > 0 &&
    (findDetail(candidate)?.timeline.length ?? 0) > 0 &&
    (candidate.registration?.registered_on ?? null) !== null &&
    (candidate.certificate?.not_before ?? null) !== null,
);
const candidateWithoutCapture = firstCandidate(
  (candidate) =>
    hasUsableBreakdown(candidate) &&
    (candidate.page ?? null) === null &&
    (candidate.registration?.registered_on ?? null) !== null &&
    (candidate.certificate?.not_before ?? null) !== null,
);
const candidateWithBrandMatch = firstCandidate(
  (candidate) =>
    hasUsableBreakdown(candidate) &&
    candidate.page?.has_login_form === true &&
    (candidate.page.brand_match?.brand_id ?? null) === candidate.brand_id &&
    (findDetail(candidate)?.name_variants?.length ?? 0) > 1,
);
const candidateLeadingToBrandSite = firstCandidate(
  (candidate) =>
    candidate.page?.destination?.kind === 'brand_site' &&
    !(candidate.page.redirects ?? []).some((step) => step.method === 'http'),
);
const candidateSentToBrandSite = firstCandidate(
  (candidate) =>
    candidate.page?.destination?.kind === 'brand_site' &&
    candidate.page.redirects?.[0]?.method === 'http',
);
const candidateWithSiteBuilder = firstCandidate(
  (candidate) =>
    (candidate.page?.site_builders ?? []).length > 0 &&
    (candidate.page?.redirects ?? null) !== null,
);
const candidateWithDefaultPage = firstCandidate(
  (candidate) =>
    (candidate.page?.default_page ?? null) !== null && (candidate.page?.title ?? null) !== null,
);
const homoglyphCandidate = firstCandidate(
  (candidate) =>
    candidate.match_kind === 'homoglyph' &&
    candidate.is_internationalized &&
    hasUsableBreakdown(candidate),
);
const candidateWithoutBreakdown = firstCandidate(
  (candidate) =>
    findDetail(candidate) !== undefined &&
    findDetail(candidate)?.score_breakdown === null &&
    (findDetail(candidate)?.timeline.length ?? 0) > 0 &&
    candidate.reasons.length > 0,
);
const candidateMissingFromDetails = firstCandidate(
  (candidate) => findDetail(candidate) === undefined && candidate.reasons.length > 0,
);

const candidateSharingNetwork = firstCandidate(
  (candidate) =>
    (candidate.hosting?.asn ?? null) !== null &&
    demoCandidates.some(
      (other) =>
        other.candidate_id !== candidate.candidate_id &&
        other.hosting?.asn === candidate.hosting?.asn,
    ),
);

const candidateWithMappedMatch = firstCandidate((candidate) => {
  const check = findDetail(candidate)?.visual_check ?? null;
  return check !== null && check.is_match && check.resemblance_map !== null;
});
const candidateWithNearMiss = firstCandidate(
  (candidate) => findDetail(candidate)?.visual_check?.is_match === false,
);
const candidateWithPageCodeSigns = firstCandidate(
  (candidate) => (candidate.page?.code?.signs?.length ?? 0) >= 2,
);
const candidateLoadingFromBrandSite = firstCandidate(
  (candidate) =>
    (candidate.page?.form_targets.length ?? 0) > 0 &&
    (candidate.page?.code?.loaded_from.some((site) => site.kind === 'brand_site') ?? false),
);
const candidateWithUrlscanFactsOnly = firstCandidate(
  (candidate) =>
    candidate.page !== null &&
    candidate.page.screenshot === null &&
    candidate.page.code === null &&
    candidate.page.form_targets.length === 0 &&
    (candidate.page.redirects ?? null) === null,
);

function readVisualCheck(candidate: CandidateRecord): VisualCheckRecord {
  const check = readDetail(candidate).visual_check;
  if (check === null) {
    throw new Error(`The demo details file has no visual check for ${candidate.candidate_id}`);
  }
  return check;
}

const CANDIDATE_PAGES: readonly { readonly name: string; readonly candidate: CandidateRecord }[] = [
  { name: 'candidate-typo', candidate: typoCandidate },
  { name: 'candidate-brand-match', candidate: candidateWithBrandMatch },
  { name: 'candidate-near-miss', candidate: candidateWithNearMiss },
  { name: 'candidate-homoglyph', candidate: homoglyphCandidate },
  { name: 'candidate-no-breakdown', candidate: candidateWithoutBreakdown },
  { name: 'candidate-brand-site', candidate: candidateLeadingToBrandSite },
  { name: 'candidate-page-code', candidate: candidateWithPageCodeSigns },
];

async function openCandidate(page: Page, candidate: CandidateRecord): Promise<void> {
  await page.goto(`/candidates/${candidate.candidate_id}`);
  await expect(page.getByTestId('candidate-title')).toHaveText(candidate.display_domain_name);
}

async function leaveDetailsOutOfManifest(page: Page): Promise<void> {
  await page.route('**/site-data/manifest.json', async (route) => {
    const response = await route.fetch();
    const manifest = (await response.json()) as { files: string[] };
    await route.fulfill({
      response,
      json: {
        ...manifest,
        files: manifest.files.filter((file) => !demoCandidateDetailsFileNames.includes(file)),
      },
    });
  });
}

function recordDetailsRequests(page: Page): string[] {
  const fileNames: string[] = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (DETAILS_FILE_REQUEST.test(path)) {
      fileNames.push(path.slice(path.lastIndexOf('/') + 1));
    }
  });
  return fileNames;
}

async function expectReasonListOnly(page: Page): Promise<void> {
  await expect(page.getByTestId('reason-bars')).toBeVisible();
  await expect(page.getByTestId('score-waterfall')).toHaveCount(0);
  await expect(page.getByTestId('name-variants')).toHaveCount(0);
  await expect(page.getByTestId('load-error')).toHaveCount(0);
}

async function readAttributes(locator: Locator, name: string): Promise<string[]> {
  return locator.evaluateAll(
    (elements, attribute) => elements.map((element) => element.getAttribute(attribute) ?? ''),
    name,
  );
}

test.describe('score waterfall', () => {
  test('walks from the starting point through the biggest pushes to the name score', async ({
    page,
  }) => {
    await openCandidate(page, typoCandidate);
    await expect(page.getByRole('heading', { level: 3, name: /model scored it$/ })).toBeVisible();
    const steps = page.getByTestId('waterfall-step');
    await expect(steps.first()).toHaveAttribute('data-kind', 'start');
    await expect(steps.last()).toHaveAttribute('data-kind', 'score');
    await expect(steps.last()).toContainText('Name score');
    await expect(steps.last()).toContainText(formatScore(nameScoreOf(typoCandidate)));
    await expect(page.locator('app-score-waterfall .tick')).toHaveText(
      WATERFALL_AXIS_TICKS.map((tick) => formatScore(tick)),
    );
    await expect(page.getByTestId('reason-bars')).toHaveCount(0);

    const contributions = readDetail(typoCandidate).score_breakdown?.contributions ?? [];
    const labelsByPush = [...contributions]
      .filter((contribution) => contribution.contribution !== 0)
      .sort((left, right) => Math.abs(right.contribution) - Math.abs(left.contribution))
      .map((contribution) => contribution.label);
    const featureLabels = await page
      .locator('[data-testid="waterfall-step"][data-kind="feature"] .label')
      .allTextContents();
    expect(featureLabels.length).toBeGreaterThan(0);
    expect(featureLabels).toEqual(labelsByPush.slice(0, featureLabels.length));
  });

  test('shows the same steps as a table', async ({ page }) => {
    await openCandidate(page, typoCandidate);
    const stepCount = await page.getByTestId('waterfall-step').count();
    const toggle = page.getByTestId('waterfall-view-toggle');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-pressed', 'true');
    const table = page.getByTestId('waterfall-table');
    await expect(table.locator('tbody tr')).toHaveCount(stepCount);
    await expect(table.locator('tbody tr').last()).toContainText(
      formatScore(nameScoreOf(typoCandidate)),
    );
    await toggle.click();
    await expect(page.getByTestId('score-waterfall')).toBeVisible();
  });
});

test.describe('annotated name', () => {
  test('pointing at a bar lights the part of the name it reads, and the other way', async ({
    page,
  }) => {
    await openCandidate(page, typoCandidate);
    const title = page.getByTestId('candidate-title');
    const linkedStep = page.locator('[data-testid="waterfall-step"].is-linked').first();
    const feature = (await linkedStep.getAttribute('data-feature')) ?? '';
    expect(feature).not.toBe('');

    await linkedStep.hover();
    await expect(title.locator(`.reason-mark[data-reason="${feature}"]`)).toHaveClass(/is-active/);
    expect(await title.locator('.is-lit').count()).toBeGreaterThan(0);
    await page.getByRole('heading', { level: 2, name: 'Evidence' }).hover();
    await expect(title.locator('.is-lit')).toHaveCount(0);

    const firstMark = title.locator('.reason-mark').first();
    const reason = (await firstMark.getAttribute('data-reason')) ?? '';
    await firstMark.focus();
    await expect(
      page.locator(`[data-testid="waterfall-step"][data-feature="${reason}"]`),
    ).toHaveClass(/is-active/);
  });

  test('a typo shows where letters of the brand’s own name are left out', async ({ page }) => {
    await openCandidate(page, typoCandidate);
    const gaps = page
      .getByTestId('candidate-title')
      .locator('.has-omission-before, .has-omission-after');
    expect(await gaps.count()).toBeGreaterThan(0);
  });

  test('a letter from another alphabet keeps its own highlight', async ({ page }) => {
    await openCandidate(page, homoglyphCandidate);
    const title = page.getByTestId('candidate-title');
    expect(await title.locator('mark.non-ascii').count()).toBeGreaterThan(0);
    expect(await title.locator('.reason-mark').count()).toBeGreaterThan(0);
  });
});

test.describe('evidence sentence', () => {
  test('sums up the registration and certificate in one line', async ({ page }) => {
    await openCandidate(page, candidateWithoutCapture);
    await expect(page.getByTestId('evidence-sentence')).toHaveText(
      /^Registered \d+ days ago, certificate issued \d+ days ago$/,
    );
  });

  test('says what the captured page showed, and which brand it looks like', async ({ page }) => {
    await openCandidate(page, candidateWithBrandMatch);
    await expect(page.getByTestId('evidence-sentence')).toContainText(
      `captured page has a sign-in form and looks like ${candidateWithBrandMatch.brand_display_name}`,
    );
  });
});

test.describe('page destination', () => {
  test('shows where a page that left its own site ended up, as text only', async ({ page }) => {
    const destination = candidateLeadingToBrandSite.page?.destination ?? null;
    if (destination === null) {
      throw new Error('The demo brand-site candidate has no destination');
    }
    await openCandidate(page, candidateLeadingToBrandSite);
    await expect(page.getByTestId('evidence-sentence')).toContainText(
      'captured page led on to the brand’s own site',
    );
    const row = page.locator('[data-testid="evidence-fact"][data-kind="destination"]');
    await expect(row.locator('dt')).toHaveText('Final page');
    await expect(row.getByTestId('suspected-text')).toHaveText(destination.display_host);
    await expect(row).toContainText('The brand’s own site');
    await expect(row.locator('a')).toHaveCount(0);
    await expect(page.getByTestId('assessment-reasons')).toContainText('Leads to the brand');
  });

  test('says when the server sent a name straight on to the brand’s own site', async ({ page }) => {
    const redirects = candidateSentToBrandSite.page?.redirects ?? [];
    const [firstStep] = redirects;
    const status = firstStep?.http_status ?? null;
    if (firstStep === undefined || status === null) {
      throw new Error('The demo has no name the server sent on to its brand’s site');
    }
    await openCandidate(page, candidateSentToBrandSite);
    await expect(page.getByTestId('evidence-sentence')).toContainText(
      /the server sent it straight on to the brand’s own site/i,
    );
    const row = page.locator('[data-testid="evidence-fact"][data-kind="destination"]');
    await expect(row).toContainText(
      `Instant redirect: the server sent it on before any page loaded (${status.toString()})`,
    );
    const section = page.getByTestId('page-code');
    await expect(section.getByTestId('redirect-summary')).toContainText('Instant redirect');
    const steps = section.getByTestId('redirect-step');
    await expect(steps).toHaveCount(redirects.length);
    await expect(steps.first().getByTestId('suspected-text')).toHaveText(firstStep.display_host);
    await expect(steps.first()).toContainText(PAGE_DESTINATION_KIND_LABELS[firstStep.kind]);
    await expect(steps.first()).toContainText(`Server redirect (${status.toString()})`);
    await expect(section.locator('a, img')).toHaveCount(0);
  });

  test('says a page that stayed put ended on its own site', async ({ page }) => {
    await openCandidate(page, candidateWithBrandMatch);
    const row = page.locator('[data-testid="evidence-fact"][data-kind="destination"]');
    await expect(row.locator('dd .value')).toHaveText('This same site');
    await expect(row.getByTestId('suspected-text')).toHaveCount(0);
  });
});

test.describe('name variants', () => {
  test('lists the model’s score for each edited name, never a verdict or a link', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithBrandMatch);
    const variants = readDetail(candidateWithBrandMatch).name_variants ?? [];
    const section = page.getByTestId('name-variants');
    await expect(section.getByRole('heading', { level: 2 })).toHaveText('If the name were…');
    const rows = section.getByTestId('name-variant');
    await expect(rows).toHaveCount(variants.length);
    for (const [index, variant] of variants.entries()) {
      const row = rows.nth(index);
      await expect(row).toHaveAttribute('data-edit-kind', variant.edit_kind);
      await expect(row).toContainText(variant.display_domain_name);
      await expect(row).toContainText(formatScore(variant.risk_score));
    }
    await expect(section).not.toContainText(/safe|legitimate|confirmed|suspected/i);
    const titles = await section
      .locator('[title]')
      .evaluateAll((elements) => elements.map((element) => element.getAttribute('title') ?? ''));
    expect(titles.filter((title) => /suspected|safe|confirmed/i.test(title))).toEqual([]);
    await expect(section.locator('a, [href], [src], [routerlink]')).toHaveCount(0);
  });
});

test.describe('shared evidence', () => {
  test('says how many other candidates share the network, without a link', async ({ page }) => {
    const candidate = candidateSharingNetwork;
    const sharingCount = demoCandidatesWhere(
      (other) =>
        other.candidate_id !== candidate.candidate_id &&
        other.hosting?.asn === candidate.hosting?.asn,
    ).length;
    await openCandidate(page, candidate);
    const shared = page.locator('[data-testid="shared-link"][data-fact="asn"]');
    await expect(shared).toHaveText(
      `Shared with ${sharingCount.toString()} other candidate${sharingCount === 1 ? '' : 's'}`,
    );
    await expect(shared).not.toHaveAttribute('href');
  });
});

test.describe('what made the page', () => {
  test('names the site builder in the evidence and in the page capture panel', async ({ page }) => {
    const [builder] = candidateWithSiteBuilder.page?.site_builders ?? [];
    if (builder === undefined) {
      throw new Error('The demo has no page made with a site builder');
    }
    await openCandidate(page, candidateWithSiteBuilder);
    const row = page.locator('[data-testid="evidence-fact"][data-kind="builder"]');
    await expect(row.locator('dt')).toHaveText('Built with');
    await expect(row).toContainText(SITE_BUILDER_LABELS[builder.builder]);
    await expect(row).toContainText(SITE_BUILDER_KIND_LABELS[builder.kind]);
    const builders = page.getByTestId('page-code').getByTestId('site-builders').locator('li');
    await expect(builders.first()).toHaveAttribute('data-builder', builder.builder);
    await expect(builders.first()).toContainText(SITE_BUILDER_LABELS[builder.builder]);
  });

  test('names the default page a captured page is', async ({ page }) => {
    const defaultPage = candidateWithDefaultPage.page?.default_page ?? null;
    if (defaultPage === null) {
      throw new Error('The demo has no default page');
    }
    await openCandidate(page, candidateWithDefaultPage);
    await expect(page.locator('[data-testid="evidence-fact"][data-kind="page"]')).toContainText(
      DEFAULT_PAGE_KIND_LABELS[defaultPage.kind],
    );
  });
});

test.describe('evidence', () => {
  test('lists only the facts we have, and names the lookups that found nothing', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithoutCapture);
    const evidence = page.getByTestId('evidence-facts');
    await expect(
      page.getByTestId('assessment').getByRole('heading', { name: 'Records', exact: true }),
    ).toBeVisible();
    const kinds = await readAttributes(evidence.getByTestId('evidence-fact'), 'data-kind');
    expect(kinds.slice(0, 2)).toEqual(['registration', 'certificate']);
    expect(kinds).toContain('sightings');
    expect(kinds).not.toContain('page');
    await expect(evidence).not.toContainText('Unknown');
    await expect(page.getByTestId('evidence-missing')).toContainText('page');
  });
});

test.describe('connected names', () => {
  const sharesAnything = (candidate: CandidateRecord): boolean =>
    candidate.campaign_id !== null ||
    SHARED_FACTS.some((fact) =>
      demoCandidates.some((other) => isSharingFact(candidate, other, fact)),
    );

  test('draws every name on the same network round its hub, each opening its record by id', async ({
    page,
  }) => {
    const candidate = candidateSharingNetwork;
    const sharing = demoCandidatesWhere((other) => isSharingFact(candidate, other, 'asn'));
    await openCandidate(page, candidate);
    const graph = page.getByTestId('connections-graph');
    await expect(graph.getByRole('heading', { level: 2 })).toHaveText(
      /^Connected to \d+ other names?$/,
    );
    const row = graph.locator('[data-testid="connection-hub"][data-hub-id="record:asn"]');
    const link = row.getByTestId('connection-hub-link');
    await expect(link).toHaveText(
      `${sharing.length.toString()} other${sharing.length === 1 ? '' : 's'}`,
    );
    await expect(link).toHaveAttribute('href', `/?focus=${candidate.candidate_id}`);

    const dots = graph.getByTestId('connection-name');
    const ids = await dots.evaluateAll((links) =>
      links.map((link) => link.getAttribute('data-id') ?? ''),
    );
    for (const other of sharing) {
      expect(ids).toContain(other.candidate_id);
    }
    expect(ids).not.toContain(candidate.candidate_id);
    const paths = await dots.evaluateAll((links) =>
      links.map((link) => link.getAttribute('href') ?? ''),
    );
    expect(paths).toEqual(ids.map((id) => `/candidates/${id}`));
    await expect(dots.first()).toHaveAttribute('tabindex', '-1');

    const firstId = ids[0] ?? '';
    const first = demoCandidates.find((other) => other.candidate_id === firstId);
    if (first === undefined) {
      throw new Error('the first dot names no listed candidate');
    }
    await dots.first().hover();
    await expect(graph.getByTestId('connections-readout')).toContainText(first.display_domain_name);
    await dots.first().click();
    await expect(page).toHaveURL(`/candidates/${firstId}`);
    await expect(page.getByTestId('candidate-title')).toHaveText(first.display_domain_name);
  });

  test('puts a campaign member’s campaign first and opens the map on it', async ({ page }) => {
    const campaign = demoCampaigns.find((record) => record.candidate_count > 2);
    const member = demoCandidates.find(
      (candidate) => candidate.campaign_id === campaign?.campaign_id,
    );
    if (!campaign || !member) {
      throw new Error('the demo dataset has no campaign of three or more');
    }
    await openCandidate(page, member);
    const rows = page.getByTestId('connections-graph').getByTestId('connection-hub');
    await expect(rows.first()).toHaveAttribute('data-hub-id', 'campaign');
    await expect(rows.first()).toContainText('Same suspected campaign');
    const link = rows.first().getByTestId('connection-hub-link');
    await expect(link).toHaveText(`${String(campaign.candidate_count - 1)} others`);
    await expect(link).toHaveAttribute('href', `/?focus=${member.candidate_id}`);
    await expect(page.getByTestId('connections-graph')).not.toContainText(/[0-9a-f]{32}/);
  });

  test('a name that shares nothing with another has no connections card', async ({ page }) => {
    const loner = demoCandidates.find((candidate) => !sharesAnything(candidate));
    if (!loner) {
      throw new Error('the demo dataset has no candidate that shares nothing');
    }
    await openCandidate(page, loner);
    await expect(page.getByTestId('evidence-facts')).toBeVisible();
    await expect(page.getByTestId('connections-graph')).toHaveCount(0);
  });
});

test.describe('details files', () => {
  test('a candidate page fetches only the details file that holds its candidate', async ({
    page,
  }) => {
    const detailRequests = recordDetailsRequests(page);
    await openCandidate(page, typoCandidate);
    await expect(page.getByTestId('score-waterfall')).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(demoCandidateDetailsFileNames).toHaveLength(16);
    expect(detailRequests).toEqual([candidateDetailsFileName(typoCandidate.candidate_id)]);
  });
});

test.describe('without a breakdown', () => {
  test('a candidate whose breakdown is null keeps its reason list', async ({ page }) => {
    await openCandidate(page, candidateWithoutBreakdown);
    await expectReasonListOnly(page);
  });

  test('a candidate missing from the details file looks as it did before', async ({ page }) => {
    await openCandidate(page, candidateMissingFromDetails);
    await expectReasonListOnly(page);
    await expect(page.getByTestId('evidence-facts')).toBeVisible();
  });

  test('a manifest without the details files never fetches one', async ({ page }) => {
    const detailRequests = recordDetailsRequests(page);
    await leaveDetailsOutOfManifest(page);
    await openCandidate(page, typoCandidate);
    await expectReasonListOnly(page);
    await page.waitForLoadState('networkidle');
    expect(detailRequests, 'details files are only fetched when listed').toEqual([]);
  });

  test('a details file that fails validation is left out quietly', async ({ page }) => {
    await page.route(DETAILS_FILE_REQUEST, async (route) => {
      await route.fulfill({
        json: { schema_version: 1, candidates: [{ candidate_id: typoCandidate.candidate_id }] },
      });
    });
    await openCandidate(page, typoCandidate);
    await expectReasonListOnly(page);
  });
});

test.describe('page capture', () => {
  test('says which brand the screenshot looks like, how similar it is and what a match needed', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithMappedMatch);
    const check = readVisualCheck(candidateWithMappedMatch);
    const [closest] = check.brands;
    const panel = page.getByTestId('page-capture');
    await expect(panel.getByTestId('visual-verdict')).toHaveText(
      `Looks like ${candidateWithMappedMatch.brand_display_name}`,
    );
    await expect(panel.getByTestId('visual-similarity')).toHaveText(
      formatSimilarity(closest?.similarity ?? 0),
    );
    await expect(panel.getByTestId('visual-needed')).toContainText(
      formatSimilarity(check.required_similarity),
    );
    await expect(panel.getByTestId('similarity-row')).toHaveCount(
      check.brands.length +
        (check.unbranded_similarity === null ? 0 : 1) +
        ((check.default_page ?? null) === null ? 0 : 1),
    );
    await expect(panel.getByTestId('match-rule')).toHaveCount(3);
    await expect(panel.locator('[data-testid="match-rule"][data-state="missed"]')).toHaveCount(0);
    await expect(panel.getByTestId('reference-page').getByRole('link')).toHaveAttribute(
      'href',
      closest?.reference_page?.urlscan_result_url ?? '',
    );
    await expect(page.locator('[data-testid="evidence-fact"][data-kind="page"]')).toContainText(
      `Screenshot looks like ${candidateWithMappedMatch.brand_display_name} (${formatSimilarity(closest?.similarity ?? 0)})`,
    );
  });

  test('lays the resemblance map over the grayed screenshot, with its table a click away', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithMappedMatch);
    const resemblanceMap = readVisualCheck(candidateWithMappedMatch).resemblance_map;
    const panel = page.getByTestId('page-capture');
    const overlay = panel.getByTestId('resemblance-overlay');
    const image = panel.locator('img');
    await expect(overlay.locator('.cell')).toHaveCount(
      (resemblanceMap?.column_count ?? 0) * (resemblanceMap?.row_count ?? 0),
    );
    await expect(image).toHaveClass(/is-muted/);
    await image.scrollIntoViewIfNeeded();
    const [imageBox, overlayBox] = await Promise.all([image.boundingBox(), overlay.boundingBox()]);
    expect(Math.abs((overlayBox?.width ?? 0) - (imageBox?.width ?? 1))).toBeLessThan(1);
    expect(Math.abs((overlayBox?.height ?? 0) - (imageBox?.height ?? 1))).toBeLessThan(1);
    await expect(panel.getByTestId('resemblance-key')).toContainText('Strongest at the');

    await panel.getByTestId('capture-view-table').click();
    await expect(panel.getByTestId('capture-view-table')).toHaveAttribute('aria-pressed', 'true');
    await expect(panel.getByTestId('resemblance-table').locator('tbody tr')).toHaveCount(
      resemblanceMap?.row_count ?? 0,
    );

    await panel.getByTestId('capture-view-screenshot').click();
    await expect(overlay).toHaveCount(0);
    await expect(image).not.toHaveClass(/is-muted/);
  });

  test('says how far a near miss fell short, never that it looks like a brand', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithNearMiss);
    const panel = page.getByTestId('page-capture');
    await expect(panel.getByTestId('visual-verdict')).toHaveText('No brand match');
    await expect(panel.getByTestId('visual-needed')).toContainText('points short');
    await expect(
      panel.locator('[data-testid="match-rule"][data-state="missed"]').first(),
    ).toBeVisible();
    await expect(page.locator('[data-testid="evidence-fact"][data-kind="page"]')).not.toContainText(
      'looks like',
    );
  });

  test('without a captured page, says so once in the evidence and shows no capture panel', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithoutCapture);
    await expect(page.getByTestId('evidence-missing')).toContainText(
      /Not found yet: .*page capture/,
    );
    await expect(page.getByTestId('page-capture')).toHaveCount(0);
    await expect(page.getByTestId('visual-check')).toHaveCount(0);
  });

  test('without the details file, keeps the screenshot and the match from candidates.json', async ({
    page,
  }) => {
    await leaveDetailsOutOfManifest(page);
    await openCandidate(page, candidateWithMappedMatch);
    const panel = page.getByTestId('page-capture');
    await expect(panel.locator('img')).toBeVisible();
    await expect(panel.getByTestId('visual-verdict')).toHaveText(
      `Looks like ${candidateWithMappedMatch.brand_display_name}`,
    );
    await expect(panel.getByTestId('resemblance-overlay')).toHaveCount(0);
    await expect(page.getByTestId('load-error')).toHaveCount(0);
  });
});

test.describe('page code', () => {
  test('lists the signs our sandbox saw in the page’s code, then the others it looked for', async ({
    page,
  }) => {
    const signs = candidateWithPageCodeSigns.page?.code?.signs ?? [];
    const [firstSign] = signs;
    if (firstSign === undefined) {
      throw new Error('The demo page with code signs has none');
    }
    await openCandidate(page, candidateWithPageCodeSigns);
    const section = page.getByTestId('page-capture').getByTestId('page-code');
    await expect(section).toHaveAttribute('data-state', 'recorded');
    await expect(section.getByTestId('page-code-seen-count')).toHaveText(
      `${signs.length.toString()} of ${PAGE_CODE_SIGNS.length.toString()} seen`,
    );
    const rows = section.getByTestId('page-code-sign');
    await expect(rows).toHaveCount(PAGE_CODE_SIGNS.length);
    expect(await readAttributes(rows, 'data-sign')).toEqual([
      ...signs,
      ...PAGE_CODE_SIGNS.filter((sign) => !signs.includes(sign)),
    ]);
    await expect(section.locator('[data-testid="page-code-sign"][data-state="seen"]')).toHaveCount(
      signs.length,
    );
    await expect(rows.first()).toContainText(PAGE_CODE_SIGN_LABELS[firstSign]);
    await expect(section.locator('a, img')).toHaveCount(0);
  });

  test('shows where its forms send and the other sites it loads files from, as text only', async ({
    page,
  }) => {
    const capturedPage = candidateLoadingFromBrandSite.page;
    const code = capturedPage?.code ?? null;
    const [firstTarget] = capturedPage?.form_targets ?? [];
    if (capturedPage === null || code === null || firstTarget === undefined) {
      throw new Error('The demo page loading from its brand’s site has no code or form target');
    }
    await openCandidate(page, candidateLoadingFromBrandSite);
    const section = page.getByTestId('page-code');
    const targets = section.getByTestId('form-targets').locator('li');
    await expect(targets).toHaveCount(capturedPage.form_targets.length);
    await expect(targets.first().getByTestId('suspected-text')).toHaveText(
      firstTarget.display_host,
    );
    await expect(targets.first()).toContainText(PAGE_DESTINATION_KIND_LABELS[firstTarget.kind]);
    const loadedFrom = section.getByTestId('loaded-from');
    await expect(loadedFrom.locator('li')).toHaveCount(code.loaded_from.length);
    await expect(loadedFrom.locator('li[data-kind="brand_site"]')).toContainText(
      PAGE_DESTINATION_KIND_LABELS.brand_site,
    );
    await expect(section.locator('a, img')).toHaveCount(0);
  });

  test('is left out for urlscan.io facts alone and for a page never captured', async ({ page }) => {
    await openCandidate(page, candidateWithUrlscanFactsOnly);
    await expect(page.getByTestId('no-capture')).toContainText('No sandbox capture');
    await expect(page.getByTestId('page-code')).toHaveCount(0);

    await openCandidate(page, candidateWithoutCapture);
    await expect(page.getByTestId('page-code')).toHaveCount(0);
  });
});

test.describe('on a phone', () => {
  test.use({ viewport: { width: 375, height: 812 } });

  test('the similarity plot’s labels, needed mark, values and axis never overlap', async ({
    page,
  }) => {
    await openCandidate(page, candidateWithNearMiss);
    const plot = page.getByTestId('similarity-dot-plot');
    await plot.scrollIntoViewIfNeeded();
    const overlaps = await plot.evaluate((element) => {
      const boxes = [...element.querySelectorAll('.label, .value, .needed-label, .tick')]
        .map((child) => ({
          name: `${child.className} ${child.textContent.trim()}`,
          box: child.getBoundingClientRect(),
        }))
        .filter(({ box }) => box.width > 0);
      const found: string[] = [];
      for (const [index, first] of boxes.entries()) {
        for (const second of boxes.slice(index + 1)) {
          const isOverlapping =
            first.box.left < second.box.right - 0.5 &&
            second.box.left < first.box.right - 0.5 &&
            first.box.top < second.box.bottom - 0.5 &&
            second.box.top < first.box.bottom - 0.5;
          if (isOverlapping) {
            found.push(`${first.name} / ${second.name}`);
          }
        }
      }
      return found;
    });
    expect(overlaps).toEqual([]);
  });

  test('the waterfall’s labels, bars and values never overlap', async ({ page }) => {
    await openCandidate(page, candidateWithBrandMatch);
    const waterfall = page.getByTestId('score-waterfall');
    await waterfall.scrollIntoViewIfNeeded();
    const overlaps = await waterfall.evaluate((list) => {
      const boxes = [...list.querySelectorAll('.label, .track, .value')].map((element) => ({
        name: `${element.className} ${element.textContent.trim()}`,
        box: element.getBoundingClientRect(),
      }));
      const found: string[] = [];
      for (const [index, first] of boxes.entries()) {
        for (const second of boxes.slice(index + 1)) {
          const isOverlapping =
            first.box.left < second.box.right - 0.5 &&
            second.box.left < first.box.right - 0.5 &&
            first.box.top < second.box.bottom - 0.5 &&
            second.box.top < first.box.bottom - 0.5;
          if (isOverlapping) {
            found.push(`${first.name} / ${second.name}`);
          }
        }
      }
      return found;
    });
    expect(overlaps).toEqual([]);
  });

  test('the variants table keeps its three columns in view', async ({ page }) => {
    await openCandidate(page, candidateWithBrandMatch);
    const section = page.getByTestId('name-variants');
    await section.scrollIntoViewIfNeeded();
    await expect(section.getByRole('columnheader')).toHaveText([
      'After one edit',
      'Name score',
      'Change',
    ]);
    await expect(section.getByRole('columnheader', { name: 'Change' })).toBeInViewport();
  });
});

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

for (const theme of ['light', 'dark'] as const) {
  test.describe(`${theme} theme`, () => {
    test.use({ colorScheme: theme, reducedMotion: 'reduce' });

    test.beforeEach(async ({ page }) => {
      await page.addInitScript(
        ([key, mode]) => {
          localStorage.setItem(key, mode);
        },
        [THEME_STORAGE_KEY, theme] as const,
      );
    });

    for (const { name, candidate } of CANDIDATE_PAGES) {
      test(`${name} has no serious accessibility issues`, async ({ page }) => {
        await openCandidate(page, candidate);
        await page.waitForLoadState('networkidle');
        expect(await findBlockingIssues(page)).toEqual([]);
      });
    }

    test('the resemblance map’s table has no serious accessibility issues', async ({ page }) => {
      await openCandidate(page, candidateWithMappedMatch);
      await page.getByTestId('capture-view-table').click();
      await expect(page.getByTestId('resemblance-table')).toBeVisible();
      expect(await findBlockingIssues(page)).toEqual([]);
    });

    test('the waterfall table and a lit name have no serious accessibility issues', async ({
      page,
    }) => {
      await openCandidate(page, typoCandidate);
      await page.getByTestId('candidate-title').locator('.reason-mark').first().focus();
      await page.getByTestId('waterfall-view-toggle').click();
      await expect(page.getByTestId('waterfall-table')).toBeVisible();
      expect(await findBlockingIssues(page)).toEqual([]);
    });

    for (const viewport of [
      { width: 375, height: 812 },
      { width: 1440, height: 900 },
    ] as const) {
      for (const { name, candidate } of CANDIDATE_PAGES) {
        test(`${name} at ${viewport.width.toString()} px fits and is captured`, async ({
          page,
        }) => {
          await page.setViewportSize(viewport);
          await openCandidate(page, candidate);
          await page.waitForLoadState('networkidle');
          await expect(page.locator('html.app-dark')).toHaveCount(theme === 'dark' ? 1 : 0);
          const sidewaysOverflow = await page.evaluate(
            () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
          );
          expect(sidewaysOverflow, 'the page scrolls sideways').toBeLessThanOrEqual(0);
          await page.screenshot({
            path: `e2e/screenshots/${name}-${viewport.width.toString()}-${theme}.png`,
            fullPage: true,
            animations: 'disabled',
          });
        });
      }
    }
  });
}
