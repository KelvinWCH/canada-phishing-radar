import { ApplicationRef } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type {
  CandidateRecord,
  CandidatesFile,
  ModelFile,
  PageFacts,
} from '../shared/models/site-data.models';
import { MotionPreference } from '../shared/motion/motion-preference.service';
import { SiteDataError, SiteDataLoader } from '../shared/services/site-data-loader.service';
import { buildCandidateRecord } from '../shared/testing/candidate-records';
import { buildModelFile, buildOverviewFile } from '../shared/testing/model-page-files';
import { ModelPage } from './model-page';

const PAGE: PageFacts = {
  brand_match: null,
  captured_at: '2026-12-08T13:00:00Z',
  has_login_form: true,
  destination: null,
  form_targets: [],
  code: null,
  screenshot: 'screenshots/0123456789abcdef.png',
  title: 'Sign in',
  urlscan_result_url: null,
};

function matched(candidateId: string, brandId: string, similarity: number): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: candidateId,
    display_domain_name: `${candidateId}[.]example`,
    page: { ...PAGE, brand_match: { brand_id: brandId, similarity } },
  });
}

const CANDIDATES: CandidatesFile = {
  generated_at: '2026-12-09T05:00:00Z',
  candidates: [
    matched('aaaa00000001', 'polarpay', 0.781),
    buildCandidateRecord({ candidate_id: 'aaaa00000002', page: PAGE }),
  ],
};

async function render(
  model: Observable<ModelFile | null>,
  candidates: Observable<CandidatesFile> = of(CANDIDATES),
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: SiteDataLoader,
        useValue: {
          loadModel: () => model,
          loadOverview: () => of(buildOverviewFile()),
          loadCombinedScore: () => of(null),
          loadManifest: () => of(null),
          loadCandidates: () => candidates,
          loadBrands: () => of({ brands: [], generated_at: '2026-12-09T05:00:00Z' }),
        },
      },
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(ModelPage);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

function textOf(element: Element | null): string {
  return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

describe('ModelPage', { timeout: 30_000 }, () => {
  it('shows how a name gets its score, how often the model is right and what it reads', async () => {
    const element = await render(of(buildModelFile()));

    expect(element.querySelector('h1')?.textContent).toBe('Model');
    expect(
      [...element.querySelectorAll('[data-testid="model-meta"] span')]
        .slice(0, 3)
        .map((part) => textOf(part)),
    ).toEqual(['risk-model-test', 'LightGBM, 300 trees', '19 features']);
    expect(textOf(element.querySelector('[data-testid="facts-step"]'))).toContain(
      'No score adjustment moves it',
    );
    expect(element.querySelector('[data-testid="score-example"]')).toBeNull();
    expect(element.querySelectorAll('[data-testid="site-level-count"]').length).toBe(3);
    expect(
      [...element.querySelectorAll('[data-testid="accuracy-figure"]')].map((figure) => [
        figure.getAttribute('data-figure'),
        textOf(figure.querySelector('.figure-value')),
      ]),
    ).toEqual([
      ['precision', '90%'],
      ['recall', '60%'],
      ['ranking', '95%'],
      ['training', '1,000'],
    ]);
    expect(element.querySelectorAll('[data-testid="model-feature"]').length).toBeGreaterThan(0);
    expect(textOf(element.querySelector('[data-testid="suspected-notice"]'))).toContain(
      'suspected, never confirmed',
    );
  });

  it('shows the heaviest 8 features until the reader expands the table to every one', async () => {
    const element = await render(
      of(
        buildModelFile({
          feature_count: 10,
          feature_importance: Array.from({ length: 10 }, (_, index) => ({
            feature: `feature_${String(index)}`,
            label: `Feature ${String(index)}`,
            mean_abs_contribution: 10 - index,
          })),
        }),
      ),
    );
    const rows = (): number => element.querySelectorAll('[data-testid="model-feature"]').length;
    const toggle = element.querySelector<HTMLButtonElement>('[data-testid="features-toggle"]');

    expect(rows()).toBe(8);
    expect(textOf(toggle)).toBe('Show all 10 features');
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(toggle?.getAttribute('aria-controls')).toBe('features-table');

    toggle?.click();
    await TestBed.inject(ApplicationRef).whenStable();
    expect(rows()).toBe(10);
    expect(textOf(toggle)).toBe('Show the top 8');
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
  });

  it('has no expand button when every feature fits', async () => {
    const element = await render(of(buildModelFile()));

    expect(element.querySelectorAll('[data-testid="model-feature"]').length).toBe(2);
    expect(element.querySelector('[data-testid="features-toggle"]')).toBeNull();
  });

  it('counts the captured pages the image model matched to a brand', async () => {
    const element = await render(of(buildModelFile()));

    const now = element.querySelector('[data-testid="image-model-now"]');
    expect(textOf(now?.querySelector('[data-testid="image-match-count"]') ?? null)).toBe('1');
    expect(textOf(now?.querySelector('.now-of') ?? null)).toBe('of 2 captured pages');
    const matches = [...(now?.querySelectorAll('[data-testid="image-match"]') ?? [])];
    expect(matches.map((match) => match.querySelector('a')?.getAttribute('href'))).toEqual([
      '/candidates/aaaa00000001',
    ]);
    expect(textOf(matches[0]?.querySelector('.now-similarity') ?? null)).toBe('78.1% similar');
  });

  it("says the captured pages can't be counted when the candidates fail to load", async () => {
    const element = await render(
      of(buildModelFile()),
      throwError(
        () => new SiteDataError('candidates.json', 'unavailable', 'candidates.json failed.'),
      ),
    );

    expect(textOf(element.querySelector('[data-testid="image-model-now"] .unavailable'))).toBe(
      'The captured pages can’t be counted right now.',
    );
    expect(element.querySelector('[data-testid="model-features"]')).not.toBeNull();
  });

  it('says the model is not trained yet when model.json is not published', async () => {
    const element = await render(of(null));

    expect(element.querySelector('[data-testid="empty-state"] h2')?.textContent).toBe(
      'Model not trained yet',
    );
    expect(element.querySelector('[data-testid="score-steps"]')).toBeNull();
  });
});
