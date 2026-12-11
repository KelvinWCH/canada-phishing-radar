import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type {
  LiveActivityFile,
  ModelFile,
  OverviewFile,
  SiteManifest,
} from '../shared/models/site-data.models';
import { MotionPreference } from '../shared/motion/motion-preference.service';
import { LiveActivityPoller } from '../shared/services/live-activity-poller.service';
import { SiteDataError, SiteDataLoader } from '../shared/services/site-data-loader.service';
import { buildAssessment, buildCandidateRecord } from '../shared/testing/candidate-records';
import { buildLiveActivityFile } from '../shared/testing/live-activity-files';
import { buildModelFile, buildOverviewFile } from '../shared/testing/model-page-files';
import { buildReviewsFile, buildReviewsFineTuning } from '../shared/testing/reviews-files';
import { HowItWorksPage } from './how-it-works-page';

const MANIFEST: SiteManifest = {
  schema_version: 1,
  generated_at: '2026-12-09T05:00:00Z',
  dataset_kind: 'synthetic-demo',
  pipeline_version: '0.1.0',
  model_version: 'risk-model-test',
  files: [],
  sources: [
    {
      id: 'example-feed',
      name: 'Example Feed',
      url: 'https://feed.example.org/',
      license: 'CC BY 4.0',
      item_count: 10,
      last_fetched_at: '2026-12-09T04:00:00Z',
      last_status: 'ok',
    },
  ],
};

const unavailable = (fileName: string): Observable<never> =>
  throwError(() => new SiteDataError(fileName, 'unavailable', `${fileName} could not be loaded.`));

async function render(
  overview: Observable<OverviewFile>,
  model: Observable<ModelFile | null>,
  latest: LiveActivityFile | null = null,
): Promise<HTMLElement> {
  const candidates = {
    generated_at: '2026-12-09T05:00:00Z',
    candidates: [
      buildCandidateRecord({
        candidate_id: 'aaaaaaaaaaa1',
        risk_level: 'high',
        assessment: buildAssessment('phishing_signs'),
      }),
    ],
  };
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: SiteDataLoader,
        useValue: {
          loadOverview: () => overview,
          loadCandidates: () => of(candidates),
          loadBrands: () => unavailable('brands.json'),
          loadPipelineHealth: () => unavailable('pipeline-health.json'),
          loadModel: () => model,
          loadReviews: () => of(buildReviewsFile({ fine_tuning: buildReviewsFineTuning() })),
          loadManifest: () => of(MANIFEST),
        },
      },
      {
        provide: LiveActivityPoller,
        useValue: {
          state: signal({ latest, previous: null, hasPolled: latest !== null }).asReadonly(),
          now: signal('2026-12-09T05:12:00Z').asReadonly(),
          watch: () => () => undefined,
        },
      },
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(HowItWorksPage);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('HowItWorksPage', { timeout: 30_000 }, () => {
  it('shows the tour, how often the name model is right, what it learned from and the small print', async () => {
    const element = await render(of(buildOverviewFile()), of(buildModelFile()));

    expect(element.querySelector('h1')?.textContent).toBe('How it works');
    expect(element.querySelector('.subtitle')?.textContent).toContain(
      'Reads every new website certificate as it is issued',
    );
    expect(element.querySelectorAll('[data-testid="tour-tab"]')).toHaveLength(5);
    expect(element.querySelector('[data-testid="tour-step"]')?.textContent).toBe('Step 1 of 5');
    expect([...element.querySelectorAll('h2')].map((heading) => heading.textContent)).toEqual([
      'The pipeline in five steps',
      'The name model',
    ]);
    expect(element.querySelector('[data-testid="model-accuracy"] h3')?.textContent).toBe(
      'Accuracy on held-out names',
    );
    expect(element.querySelector('[data-testid="training-lead"]')?.textContent).toContain(
      'Fine-tuned on 14 reviewed live names',
    );
    expect(element.querySelector('[data-testid="suspected-notice"]')?.textContent).toContain(
      'Every name here is suspected, never confirmed.',
    );
    expect(element.querySelector('[data-testid="data-sources"]')?.textContent).toContain(
      'Example Feed',
    );
    expect(element.querySelector('[data-testid="data-sources"]')?.textContent).toContain(
      '(CC BY 4.0)',
    );
  });

  it('shows the live rate on the certificates box while the stream is live', async () => {
    const element = await render(
      of(buildOverviewFile()),
      of(buildModelFile()),
      buildLiveActivityFile({ certificatesPerMinute: 13_481 }),
    );

    expect(element.querySelector('[data-node="certificates"] .node-caption')?.textContent).toBe(
      '13,481 a minute, live',
    );
  });

  it('shows the day’s count on the certificates box before the stream is read', async () => {
    const element = await render(of(buildOverviewFile()), of(buildModelFile()));

    expect(element.querySelector('[data-node="certificates"] .node-caption')?.textContent).toBe(
      '1.4M in 24 h',
    );
  });

  it('says the model is not trained yet when no model is published', async () => {
    const element = await render(of(buildOverviewFile()), of(null));

    expect(element.querySelector('[data-testid="model-accuracy"]')?.textContent).toContain(
      'The model is not trained yet.',
    );
    expect(element.querySelector('[data-testid="model-training"]')?.textContent).toContain(
      'The model is not trained yet.',
    );
    expect(element.querySelector('[data-testid="pipeline-tour"]')).not.toBeNull();
  });

  it('shows "Data unavailable" when overview.json cannot be read', async () => {
    const element = await render(unavailable('overview.json'), of(null));

    expect(element.querySelector('[data-testid="pipeline-tour"]')).toBeNull();
    expect(element.querySelector('[data-testid="load-error"]')?.textContent).toContain(
      'overview.json could not be loaded.',
    );
  });
});
