import type { Page } from '@playwright/test';
import { test as base, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { CandidateRecord } from '../src/app/shared/models/site-data.models';
import {
  campaignsFileSchema,
  candidateDetailsFileSchema,
  candidatesFileSchema,
  combinedScoreFileSchema,
  liveActivityFileSchema,
  modelFileSchema,
  modelInsightsFileSchema,
  overviewFileSchema,
  pipelineHealthFileSchema,
  regulatorWarningsFileSchema,
  reviewsFileSchema,
  siteManifestSchema,
} from '../src/app/shared/services/site-data-schemas';

export const DEMO_NOW = new Date('2026-12-09T05:12:00Z');
export const LOCAL_ORIGIN = 'http://127.0.0.1:4300';
export const THEME_STORAGE_KEY = 'phishing-radar.theme';

const DEMO_DATA_DIRECTORY = resolve(process.cwd(), '../docs/contract/demo-site-data');

function readDemoJson(fileName: string): unknown {
  return JSON.parse(readFileSync(resolve(DEMO_DATA_DIRECTORY, fileName), 'utf8')) as unknown;
}

export const demoManifest = siteManifestSchema.parse(readDemoJson('manifest.json'));
export const demoOverview = overviewFileSchema.parse(readDemoJson('overview.json'));
export const demoCandidates = candidatesFileSchema.parse(
  readDemoJson('candidates.json'),
).candidates;
export const demoSignalCandidates = demoCandidates.filter(
  (candidate) => candidate.assessment.outcome === 'phishing_signs',
);
export const demoCandidateDetailsFileNames = demoManifest.files.filter((fileName) =>
  /^candidate-details-[a-p]\.json$/u.test(fileName),
);
export const demoCandidateDetails = demoCandidateDetailsFileNames.flatMap(
  (fileName) => candidateDetailsFileSchema.parse(readDemoJson(fileName)).candidates,
);
export const demoCampaigns = campaignsFileSchema.parse(readDemoJson('campaigns.json')).campaigns;
export const demoWarnings = regulatorWarningsFileSchema.parse(
  readDemoJson('regulator-warnings.json'),
).warnings;
export const demoLive = liveActivityFileSchema.parse(readDemoJson('live.json'));
export const demoModel = modelFileSchema.parse(readDemoJson('model.json'));
export const demoReviews = reviewsFileSchema.parse(readDemoJson('reviews.json'));
export const demoPipelineHealth = pipelineHealthFileSchema.parse(
  readDemoJson('pipeline-health.json'),
);
export const demoModelInsights = modelInsightsFileSchema.parse(readDemoJson('model-insights.json'));
export const demoCombinedScore = combinedScoreFileSchema.parse(readDemoJson('combined-score.json'));

function listRowKeyOf(candidate: CandidateRecord): string {
  return candidate.registrable_domain_name ?? candidate.candidate_id;
}

/** How many rows the candidate list shows for these candidates: one for each registered name. */
export function countListRows(candidates: readonly CandidateRecord[]): number {
  return new Set(candidates.map(listRowKeyOf)).size;
}

/** The candidate list's result line when a filter leaves these candidates. */
export function resultLine(shown: readonly CandidateRecord[]): string {
  const totalRowCount = countListRows(demoCandidates);
  const rowCount = countListRows(shown);
  return rowCount === totalRowCount
    ? `${totalRowCount} suspected`
    : `${rowCount} of ${totalRowCount} suspected`;
}

/**
 * The demo candidates that pass `predicate`, as a filter of the candidate list would leave them.
 */
export function demoCandidatesWhere(
  predicate: (candidate: CandidateRecord) => boolean,
): CandidateRecord[] {
  return demoCandidates.filter(predicate);
}

/**
 * Expects the candidate list to show exactly these candidates: its rows of all rows, and beside
 * them the host names when some share a row.
 */
export async function expectListShows(
  page: Page,
  shown: readonly CandidateRecord[],
): Promise<void> {
  await expect(page.getByTestId('result-count')).toHaveText(resultLine(shown));
  const hosts = page.getByTestId('result-hosts');
  if (countListRows(shown) === shown.length) {
    await expect(hosts).toHaveCount(0);
  } else {
    await expect(hosts).toContainText(`${shown.length} host names`);
  }
}

function firstCandidate(predicate: (candidate: CandidateRecord) => boolean): CandidateRecord {
  const candidate = demoCandidates.find(predicate);
  if (!candidate) {
    throw new Error('The demo dataset has no candidate for this test');
  }
  return candidate;
}

export const candidateWithScreenshot = firstCandidate(
  (candidate) => (candidate.page?.screenshot ?? null) !== null,
);
export const candidateWithExamples = firstCandidate(
  (candidate) => candidate.example_urls.length > 0,
);
export const probablyLegitimateCandidate = firstCandidate(
  (candidate) =>
    candidate.risk_level === 'high' && candidate.assessment.outcome === 'probably_legitimate',
);
export const candidateWithEveryDirection = firstCandidate(
  (candidate) => new Set(candidate.assessment.reasons.map((reason) => reason.points_to)).size === 3,
);
export const candidateWithoutAssessmentReasons = firstCandidate(
  (candidate) => candidate.assessment.reasons.length === 0,
);

export const ROUTES: readonly {
  readonly path: string;
  readonly name: string;
  readonly heading: RegExp;
}[] = [
  { path: '/', name: 'network', heading: /^Suspected phishing domains$/ },
  {
    path: `/candidates/${candidateWithExamples.candidate_id}`,
    name: 'candidate-detail',
    heading: /\[\.\]/,
  },
  { path: '/how-it-works', name: 'how-it-works', heading: /^How it works$/ },
  { path: '/model', name: 'model', heading: /^Model$/ },
  { path: '/about', name: 'about', heading: /^About$/ },
];

const PICKED_ROUTES = process.env['PR_E2E_ROUTES']?.split(',').filter((name) => name !== '');

export function isPicked(name: string): boolean {
  return PICKED_ROUTES === undefined || PICKED_ROUTES.includes(name);
}

export const ASSESSMENT_ROUTES: readonly {
  readonly path: string;
  readonly name: string;
  readonly heading: RegExp;
}[] = [
  {
    path: `/candidates/${probablyLegitimateCandidate.candidate_id}`,
    name: 'candidate-probably-legitimate',
    heading: /\[\.\]/,
  },
  {
    path: `/candidates/${candidateWithEveryDirection.candidate_id}`,
    name: 'candidate-mixed-reasons',
    heading: /\[\.\]/,
  },
  {
    path: `/candidates/${candidateWithoutAssessmentReasons.candidate_id}`,
    name: 'candidate-no-reasons',
    heading: /\[\.\]/,
  },
];

/** What a test saw leave the page, and the console errors it expects (any other one fails it). */
export interface PageGuard {
  readonly externalRequests: string[];
  readonly consoleErrors: string[];
  readonly expectedConsoleErrors: RegExp[];
}

/**
 * The origins a project's pages may reach: the LAN build's own, or the public site's and its
 * data's.
 */
export interface GuardOptions {
  readonly allowedOrigins: readonly string[];
}

export const test = base.extend<{ guard: PageGuard } & GuardOptions>({
  allowedOrigins: [[LOCAL_ORIGIN], { option: true }],
  guard: [
    async ({ page, allowedOrigins }, use) => {
      const guard: PageGuard = {
        externalRequests: [],
        consoleErrors: [],
        expectedConsoleErrors: [],
      };
      await page.route('**/*', async (route) => {
        const url = route.request().url();
        if (allowedOrigins.some((origin) => url.startsWith(`${origin}/`))) {
          await route.continue();
          return;
        }
        guard.externalRequests.push(url);
        await route.abort('blockedbyclient');
      });
      page.on('console', (message) => {
        if (message.type() === 'error') {
          guard.consoleErrors.push(message.text());
        }
      });
      page.on('pageerror', (error) => {
        guard.consoleErrors.push(error.message);
      });
      await page.clock.setFixedTime(DEMO_NOW);
      await use(guard);
      expect(guard.externalRequests, 'requests that tried to leave the allowed origins').toEqual(
        [],
      );
      const unexpectedConsoleErrors = guard.consoleErrors.filter(
        (message) => !guard.expectedConsoleErrors.some((pattern) => pattern.test(message)),
      );
      expect(unexpectedConsoleErrors, 'console errors, including CSP violations').toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

const REVEAL_TIMEOUT_MILLISECONDS = 30_000;

/** Waits until the page's network has revealed its names. */
export async function expectNetworkRevealed(page: Page): Promise<void> {
  await expect(page.locator('[data-reveal]')).toHaveAttribute('data-reveal', 'done', {
    timeout: REVEAL_TIMEOUT_MILLISECONDS,
  });
}
